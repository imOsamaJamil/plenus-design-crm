import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createReadStream } from 'node:fs';
import PDFDocument from 'pdfkit';
import nodemailer from 'nodemailer';
import Stripe from 'stripe';
import { pool, transaction } from './db.js';

const app = express();
const port = Number(process.env.API_PORT || 3001);
const jwtSecret = process.env.JWT_SECRET;
const secureCookie = process.env.NODE_ENV === 'production';
const roles = ['owner', 'admin', 'manager', 'designer', 'production', 'finance', 'viewer'];
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
let activeSmtpConfig = process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASSWORD && process.env.SMTP_FROM ? { host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),security:String(process.env.SMTP_SECURE)==='true'?'SSL/TLS':'STARTTLS',username:process.env.SMTP_USER,password:process.env.SMTP_PASSWORD,fromName:'Plenus Design',fromEmail:process.env.SMTP_FROM,replyTo:'' } : null;
function createSmtpTransport(config) { const ssl=config.security==='SSL/TLS';return nodemailer.createTransport({host:config.host,port:Number(config.port),secure:ssl,requireTLS:config.security==='STARTTLS',auth:{user:config.username,pass:config.password}}); }
let activeStripeSecret = process.env.STRIPE_SECRET_KEY || '';
let activeStripeMode = activeStripeSecret.startsWith('sk_live_')?'Live':'Test';
let activeStripeCurrency = String(process.env.STRIPE_CURRENCY||'usd').toUpperCase();

app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'same-site' } }));
app.post('/api/webhooks/stripe', express.raw({ type: 'application/json', limit: '1mb' }), asyncRoute(async (req, res) => {
  if (!activeStripeSecret || !process.env.STRIPE_WEBHOOK_SECRET) return res.status(503).send('Stripe webhook is not configured.');
  let event;
  try { event = new Stripe(activeStripeSecret).webhooks.constructEvent(req.body, req.get('stripe-signature') || '', process.env.STRIPE_WEBHOOK_SECRET); }
  catch { return res.status(400).send('Invalid Stripe webhook signature.'); }
  if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
    const session = event.data.object;
    if (session.payment_status === 'paid' && session.metadata?.invoice_id && session.id) {
      await transaction(async conn => {
        const [existing] = await conn.query('SELECT id FROM payments WHERE provider_reference=? LIMIT 1', [session.id]);
        if (existing.length) return;
        const [invoiceRows] = await conn.query('SELECT id,total,paid_total FROM invoices WHERE id=? FOR UPDATE', [session.metadata.invoice_id]);
        const invoice = invoiceRows[0];
        if (!invoice) return;
        const amount = Number(session.amount_total || 0) / 100;
        await conn.query("INSERT INTO payments (id,invoice_id,amount,currency,method,status,provider_reference,paid_at) VALUES (?,?,?,?,'stripe','succeeded',?,NOW())", [randomUUID(),invoice.id,amount,session.currency || 'usd',session.id]);
        const paid = Math.round((Number(invoice.paid_total) + amount) * 100) / 100;
        await conn.query('UPDATE invoices SET paid_total=?,status=? WHERE id=?', [paid, paid >= Number(invoice.total) ? 'paid' : 'partially_paid', invoice.id]);
      });
    }
  }
  res.json({ received: true });
}));
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET' && req.path.startsWith('/api/')) {
    const origin = req.get('origin');
    const host = req.get('host');
    if (origin && new URL(origin).host !== host) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  next();
});

function signToken(user) {
  if (!jwtSecret || jwtSecret.length < 32) throw new Error('JWT_SECRET must be set to a random value of at least 32 characters.');
  return jwt.sign({ sub: user.id, role: user.role }, jwtSecret, { expiresIn: '8h', issuer: 'plenus-crm' });
}
function sessionToken(req) {
  const cookie = String(req.headers.cookie || '').split(';').map((item) => item.trim()).find((item) => item.startsWith('plenus_session='));
  return cookie ? decodeURIComponent(cookie.slice('plenus_session='.length)) : '';
}
function setSession(res, user) {
  res.cookie('plenus_session', signToken(user), { httpOnly: true, secure: secureCookie, sameSite: 'strict', path: '/', maxAge: 8 * 60 * 60 * 1000 });
}
function asyncRoute(handler) { return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next); }
function validate(schema, input) {
  const result = schema.safeParse(input);
  if (!result.success) {
    const error = new Error(result.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`).join('; '));
    error.status = 400;
    throw error;
  }
  return result.data;
}
function notFound(res, what = 'Record') { return res.status(404).json({ error: `${what} not found.` }); }

app.get('/api/health', asyncRoute(async (_req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok', database: 'connected' });
}));
app.get('/api/auth/setup-status',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT id FROM users LIMIT 1');res.json({needsSetup:rows.length===0});}));

app.post('/api/auth/bootstrap', authLimiter, asyncRoute(async (req, res) => {
  const body = validate(z.object({ name: z.string().trim().min(2).max(160), email: z.email().max(254), password: z.string().min(12).max(128) }), req.body);
  if (!process.env.BOOTSTRAP_TOKEN || process.env.BOOTSTRAP_TOKEN.length < 16) return res.status(503).json({ error: 'Owner setup is not available because the server bootstrap token is not configured.' });
  const [rows] = await pool.query('SELECT id FROM users LIMIT 1');
  if (rows.length) return res.status(409).json({ error: 'The workspace owner has already been created.' });
  const user = { id: randomUUID(), name: body.name, email: body.email.toLowerCase(), role: 'owner' };
  await pool.query('INSERT INTO users (id,name,email,password_hash,role) VALUES (?,?,?,?,?)', [user.id, user.name, user.email, await bcrypt.hash(body.password, 12), user.role]);
  setSession(res, user);
  res.status(201).json({ user });
}));

app.post('/api/auth/login', authLimiter, asyncRoute(async (req, res) => {
  const body = validate(z.object({ email: z.email().max(254), password: z.string().min(1).max(128) }), req.body);
  const [rows] = await pool.query('SELECT id,name,email,password_hash,role,active FROM users WHERE email=? LIMIT 1', [body.email.toLowerCase()]);
  const user = rows[0];
  if (!user || !user.active || !(await bcrypt.compare(body.password, user.password_hash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
  setSession(res, user);
  res.json({ user: { id: user.id, name: user.name, email: user.email, role: user.role } });
}));

app.post('/api/auth/logout', (_req, res) => { res.clearCookie('plenus_session', { httpOnly: true, secure: secureCookie, sameSite: 'strict', path: '/' }); res.status(204).end(); });
app.get('/api/auth/me', asyncRoute(async (req, res) => {
  const token = sessionToken(req);
  if (!token || !jwtSecret) return res.status(401).json({ error: 'Sign in required.' });
  try {
    const claims = jwt.verify(token, jwtSecret, { issuer: 'plenus-crm' });
    const [rows] = await pool.query('SELECT id,name,email,role,active FROM users WHERE id=? LIMIT 1', [claims.sub]);
    if (!rows[0]?.active) return res.status(401).json({ error: 'Sign in required.' });
    res.json({ user: rows[0] });
  } catch { res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
}));

async function requireAuth(req, res, next) {
  try {
    if (!jwtSecret) return res.status(503).json({ error: 'Authentication is not configured. Set JWT_SECRET.' });
    const claims = jwt.verify(sessionToken(req), jwtSecret, { issuer: 'plenus-crm' });
    const [rows] = await pool.query('SELECT id,name,email,role,active FROM users WHERE id=? LIMIT 1', [claims.sub]);
    if (!rows[0]?.active) return res.status(401).json({ error: 'Sign in required.' });
    req.user = rows[0];
    next();
  } catch { res.status(401).json({ error: 'Sign in required.' }); }
}
app.use('/api', (req, res, next) => {const path=req.path.startsWith('/api/')?req.path:`${req.baseUrl}${req.path}`;const publicPaths=['/api/health','/api/auth/setup-status','/api/auth/bootstrap','/api/auth/login','/api/auth/logout','/api/auth/me'];return publicPaths.includes(path)||path.startsWith('/api/marketing/unsubscribe/')?next():requireAuth(req,res,next);});
app.use('/api', (req,res,next) => {
  if (!req.user || !['POST','PATCH','PUT','DELETE'].includes(req.method)) return next();
  res.once('finish',()=>{if(res.statusCode<400)pool.query('INSERT INTO audit_log (actor_id,action,entity_type,entity_id,details) VALUES (?,?,?,?,?)',[req.user.id,req.method,req.path.split('/')[2]||'unknown',req.params.id||null,JSON.stringify({path:req.path})]).catch(error=>console.error('Audit write failed:',error.message));});
  next();
});
app.put('/api/auth/profile',asyncRoute(async(req,res)=>{const d=validate(z.object({name:z.string().trim().min(2).max(160),email:z.email().max(254),currentPassword:z.string().max(128).optional(),newPassword:z.string().min(12).max(128).optional()}),req.body);if(Boolean(d.currentPassword)!==Boolean(d.newPassword))return res.status(400).json({error:'Enter both your current and new password to change your password.'});const email=d.email.trim().toLowerCase();const [existing]=await pool.query('SELECT id FROM users WHERE LOWER(email)=? AND id<>? LIMIT 1',[email,req.user.id]);if(existing.length)return res.status(409).json({error:'Another account already uses this email address.'});let passwordHash=null;if(d.newPassword){const [rows]=await pool.query('SELECT password_hash FROM users WHERE id=? LIMIT 1',[req.user.id]);if(!rows[0]||!(await bcrypt.compare(d.currentPassword,rows[0].password_hash)))return res.status(403).json({error:'Your current password is incorrect.'});passwordHash=await bcrypt.hash(d.newPassword,12);}await pool.query('UPDATE users SET name=?,email=?,password_hash=COALESCE(?,password_hash) WHERE id=?',[d.name,email,passwordHash,req.user.id]);res.json({user:{id:req.user.id,name:d.name,email,role:req.user.role}});}));

const stateKeySchema=z.enum(['projects','proposals','invoices','folders','settings']);
app.get('/api/workspace-state',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT state_key,state_json,updated_at FROM workspace_state WHERE user_id=?',[req.user.id]);res.json({data:Object.fromEntries(rows.map(row=>[row.state_key,typeof row.state_json==='string'?JSON.parse(row.state_json):row.state_json]))});}));
app.put('/api/workspace-state/:key',asyncRoute(async(req,res)=>{const key=validate(stateKeySchema,req.params.key);const state=validate(z.array(z.record(z.string(),z.unknown())).max(10000),req.body);await pool.query('INSERT INTO workspace_state (user_id,state_key,state_json) VALUES (?,?,?) ON DUPLICATE KEY UPDATE state_json=VALUES(state_json)',[req.user.id,key,JSON.stringify(state)]);res.json({saved:true,key});}));

const smtpSettingsInput=z.object({host:z.string().trim().min(1).max(255),port:z.coerce.number().int().min(1).max(65535),security:z.enum(['STARTTLS','SSL/TLS','None']),username:z.string().min(1).max(254),password:z.string().min(1).max(500),fromName:z.string().trim().min(1).max(160),fromEmail:z.email().max(254),replyTo:z.email().max(254).or(z.literal('')).optional()});
function smtpPublic(config){return config?{host:config.host,port:config.port,security:config.security,username:config.username,fromName:config.fromName,fromEmail:config.fromEmail,replyTo:config.replyTo||'',connected:true}:{connected:false};}
app.get('/api/settings/smtp',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});res.json({data:smtpPublic(activeSmtpConfig)});}));
app.post('/api/settings/smtp/test',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const config=validate(smtpSettingsInput,req.body);const transport=createSmtpTransport(config);await transport.verify();res.json({connected:true});}));
app.put('/api/settings/smtp',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const config=validate(smtpSettingsInput,req.body);const transport=createSmtpTransport(config);await transport.verify();activeSmtpConfig=config;res.json({data:smtpPublic(config)});}));
app.get('/api/settings/stripe',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});res.json({configured:Boolean(activeStripeSecret),mode:activeStripeMode,currency:activeStripeCurrency});}));
app.post('/api/settings/stripe/test',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const d=validate(z.object({secretKey:z.string().regex(/^sk_(test|live)_/),mode:z.enum(['Test','Live'])}),req.body);if((d.mode==='Test')!==d.secretKey.startsWith('sk_test_'))return res.status(400).json({error:'The secret key does not match the selected mode.'});const account=await new Stripe(d.secretKey).accounts.retrieve();res.json({configured:true,mode:account.livemode?'Live':'Test',accountName:account.business_profile?.name||'Stripe account'});}));
app.put('/api/settings/stripe',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const d=validate(z.object({secretKey:z.string().regex(/^sk_(test|live)_/),mode:z.enum(['Test','Live']),currency:z.string().length(3).default('USD')}),req.body);if((d.mode==='Test')!==d.secretKey.startsWith('sk_test_'))return res.status(400).json({error:'The secret key does not match the selected mode.'});const account=await new Stripe(d.secretKey).accounts.retrieve();activeStripeSecret=d.secretKey;activeStripeMode=account.livemode?'Live':'Test';activeStripeCurrency=d.currency.toUpperCase();res.json({configured:true,mode:activeStripeMode,accountName:account.business_profile?.name||'Stripe account',currency:activeStripeCurrency});}));
app.get('/api/stripe/status',asyncRoute(async(_req,res)=>res.json({configured:Boolean(activeStripeSecret),mode:activeStripeMode,currency:activeStripeCurrency})));
app.post('/api/stripe/configure',asyncRoute(async(req,res)=>{const d=validate(z.object({secretKey:z.string().regex(/^sk_(test|live)_/),mode:z.enum(['Test','Live']),currency:z.string().length(3).default('USD')}),req.body);if((d.mode==='Test')!==d.secretKey.startsWith('sk_test_'))return res.status(400).json({error:'The secret key does not match the selected mode.'});const account=await new Stripe(d.secretKey).accounts.retrieve();activeStripeSecret=d.secretKey;activeStripeMode=account.livemode?'Live':'Test';activeStripeCurrency=d.currency.toUpperCase();res.json({configured:true,mode:activeStripeMode,accountName:account.business_profile?.name||'Stripe account',currency:activeStripeCurrency});}));
app.post('/api/stripe/test',asyncRoute(async(req,res)=>{const d=validate(z.object({secretKey:z.string().regex(/^sk_(test|live)_/).optional(),mode:z.enum(['Test','Live']).optional()}),req.body);const key=d.secretKey||activeStripeSecret;if(!key)return res.status(503).json({error:'Enter a Stripe secret key first.'});if(d.mode&&((d.mode==='Test')!==key.startsWith('sk_test_')))return res.status(400).json({error:'The secret key does not match the selected mode.'});const account=await new Stripe(key).accounts.retrieve();res.json({configured:true,mode:account.livemode?'Live':'Test',accountName:account.business_profile?.name||'Stripe account'});}));

const campaignInput=z.object({name:z.string().trim().min(2).max(180),subject:z.string().trim().min(2).max(200),body:z.string().trim().min(2).max(20000),clientIds:z.array(z.uuid()).min(1).max(250).refine(ids=>new Set(ids).size===ids.length,'Select each client only once.'),confirmPermission:z.literal(true)});
const marketingSendLimiter=rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:true,legacyHeaders:false,message:{error:'Campaign send limit reached. Please try again later.'}});
const escapeEmailHtml=value=>String(value).replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const marketingPage=(title,message,token='')=>`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeEmailHtml(title)}</title><body style="margin:0;background:#080b09;color:#f0f4ed;font:16px Arial,sans-serif"><main style="max-width:520px;margin:12vh auto;padding:32px;background:#111712;border:1px solid #303d33;border-radius:12px"><h1 style="font-size:24px">${escapeEmailHtml(title)}</h1><p style="color:#aab6aa;line-height:1.6">${escapeEmailHtml(message)}</p>${token?`<form method="post" action="/api/marketing/unsubscribe/${encodeURIComponent(token)}"><button style="padding:12px 18px;border:0;border-radius:6px;background:#b9e63a;color:#10150c;font-weight:bold;cursor:pointer">Confirm unsubscribe</button></form>`:''}</main></body></html>`;
app.get('/api/marketing/unsubscribe/:token',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT email FROM email_marketing_unsubscribes WHERE token=? LIMIT 1',[req.params.token]);if(!rows[0])return res.status(404).type('html').send(marketingPage('Link expired','This unsubscribe link is not valid.'));res.type('html').send(marketingPage('Unsubscribe from emails','Confirm below to stop receiving marketing emails from Plenus Design.',req.params.token));}));
app.post('/api/marketing/unsubscribe/:token',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT email FROM email_marketing_unsubscribes WHERE token=? LIMIT 1',[req.params.token]);if(!rows[0])return res.status(404).type('html').send(marketingPage('Link expired','This unsubscribe link is not valid.'));await pool.query('INSERT IGNORE INTO email_marketing_suppressions (email) VALUES (?)',[String(rows[0].email).toLowerCase()]);res.type('html').send(marketingPage('You are unsubscribed','This email address will no longer receive marketing campaigns from Plenus Design.'));}));
app.get('/api/marketing/campaigns',asyncRoute(async(req,res)=>{if(!['owner','admin','manager'].includes(req.user.role))return res.status(403).json({error:'Manager access required.'});const [rows]=await pool.query("SELECT c.id,c.campaign_name,c.subject,c.status,c.recipient_count,c.sent_count,c.failed_count,c.created_at,(SELECT COUNT(*) FROM email_marketing_recipients r WHERE r.campaign_id=c.id AND r.status='suppressed') AS suppressed_count FROM email_marketing_campaigns c ORDER BY c.created_at DESC LIMIT 100");res.json({data:rows.map(row=>({id:row.id,name:row.campaign_name,subject:row.subject,status:row.status,recipientCount:Number(row.recipient_count),sentCount:Number(row.sent_count),failedCount:Number(row.failed_count),suppressedCount:Number(row.suppressed_count),createdAt:row.created_at}))});}));
app.get('/api/marketing/status',asyncRoute(async(req,res)=>{if(!['owner','admin','manager'].includes(req.user.role))return res.status(403).json({error:'Manager access required.'});res.json({smtpConfigured:Boolean(activeSmtpConfig),fromName:activeSmtpConfig?.fromName||'',fromEmail:activeSmtpConfig?.fromEmail||''});}));
app.post('/api/marketing/campaigns/send',marketingSendLimiter,asyncRoute(async(req,res)=>{
  if(!['owner','admin','manager'].includes(req.user.role))return res.status(403).json({error:'Manager access required.'});
  const config=activeSmtpConfig;if(!config)return res.status(503).json({error:'Configure and test SMTP in Settings before sending a campaign.'});
  const d=validate(campaignInput,req.body);const ids=d.clientIds;const [clientsToEmail]=await pool.query(`SELECT id,name,contact_name,email FROM clients WHERE id IN (${ids.map(()=>'?').join(',')}) AND status='active' AND email IS NOT NULL AND email<>''`,ids);
  if(clientsToEmail.length!==ids.length)return res.status(400).json({error:'One or more selected clients are inactive or missing an email address. Refresh the list and select eligible clients only.'});
  const emails=clientsToEmail.map(client=>String(client.email).trim().toLowerCase());const [suppressedRows]=await pool.query(`SELECT email FROM email_marketing_suppressions WHERE email IN (${emails.map(()=>'?').join(',')})`,emails);const suppressed=new Set(suppressedRows.map(row=>String(row.email).toLowerCase()));
  const campaignId=randomUUID();await pool.query('INSERT INTO email_marketing_campaigns (id,campaign_name,subject,body,status,recipient_count,created_by) VALUES (?,?,?,?,?,?,?)',[campaignId,d.name,d.subject,d.body,'sending',clientsToEmail.length,req.user.id]);
  const appUrl=(process.env.APP_URL||req.get('origin')||`${req.protocol}://${req.get('host')}`).replace(/\/$/,'');const results=[];
  for(const client of clientsToEmail){
    const email=String(client.email).trim().toLowerCase();if(suppressed.has(email)){results.push({client,status:'suppressed',error:null});continue;}
    try{let [unsubscribeRows]=await pool.query('SELECT token FROM email_marketing_unsubscribes WHERE email=? LIMIT 1',[email]);let token=unsubscribeRows[0]?.token;if(!token){token=randomUUID();await pool.query('INSERT INTO email_marketing_unsubscribes (email,token) VALUES (?,?)',[email,token]);}
      const unsubscribeUrl=`${appUrl}/api/marketing/unsubscribe/${encodeURIComponent(token)}`;const contactName=client.contact_name||client.name;const personalize=value=>String(value).replaceAll('{{contact_name}}',contactName).replaceAll('{{company_name}}',client.name);const text=personalize(d.body);const html=`<div style="font-family:Arial,sans-serif;color:#202820;line-height:1.65;white-space:pre-wrap">${escapeEmailHtml(text)}</div><hr style="border:0;border-top:1px solid #ddd;margin:24px 0"><p style="font:12px Arial,sans-serif;color:#687368">You are receiving this message from Plenus Design.<br><a href="${escapeEmailHtml(unsubscribeUrl)}">Unsubscribe from marketing emails</a></p>`;
      await createSmtpTransport(config).sendMail({from:`${config.fromName} <${config.fromEmail}>`,replyTo:config.replyTo||undefined,to:email,subject:personalize(d.subject),text:`Hello ${contactName},\n\n${text}\n\n---\nYou are receiving this message from Plenus Design.\nUnsubscribe: ${unsubscribeUrl}`,html,headers:{'List-Unsubscribe':`<${unsubscribeUrl}>`,'List-Unsubscribe-Post':'List-Unsubscribe=One-Click'}});results.push({client,status:'sent',error:null});
    }catch(error){results.push({client,status:'failed',error:error instanceof Error?error.message:'Mail delivery failed.'});}
  }
  for(const result of results)await pool.query('INSERT INTO email_marketing_recipients (id,campaign_id,client_id,client_name,recipient_email,status,error_message,sent_at) VALUES (?,?,?,?,?,?,?,?)',[randomUUID(),campaignId,result.client.id,result.client.name,String(result.client.email).toLowerCase(),result.status,result.error?String(result.error).slice(0,1000):null,result.status==='sent'?new Date():null]);
  const sentCount=results.filter(result=>result.status==='sent').length;const failedCount=results.filter(result=>result.status==='failed').length;const suppressedCount=results.filter(result=>result.status==='suppressed').length;const status=failedCount===0?'sent':sentCount===0?'failed':'partial';await pool.query('UPDATE email_marketing_campaigns SET status=?,sent_count=?,failed_count=? WHERE id=?',[status,sentCount,failedCount,campaignId]);
  res.status(201).json({data:{id:campaignId,name:d.name,subject:d.subject,status,recipientCount:clientsToEmail.length,sentCount,failedCount,suppressedCount}});
}));

const clientInput = z.object({ name: z.string().trim().min(2).max(200), contactName: z.string().max(160).optional().nullable(), email: z.email().max(254).optional().nullable(), phone: z.string().max(40).optional().nullable(), billingAddress: z.record(z.string(), z.unknown()).optional(), notes: z.string().max(20000).optional().nullable(), status: z.enum(['active','on_hold','inactive']).optional() });
app.get('/api/clients', asyncRoute(async (_req, res) => { const [rows] = await pool.query('SELECT * FROM clients ORDER BY created_at DESC'); res.json({ data: rows }); }));
app.get('/api/clients/:id', asyncRoute(async (req, res) => { const [rows] = await pool.query('SELECT * FROM clients WHERE id=?', [req.params.id]); return rows[0] ? res.json({ data: rows[0] }) : notFound(res, 'Client'); }));
app.post('/api/clients', asyncRoute(async (req, res) => { const d = validate(clientInput, req.body); const id = randomUUID(); await pool.query('INSERT INTO clients (id,name,contact_name,email,phone,billing_address,notes,status,created_by) VALUES (?,?,?,?,?,?,?,?,?)', [id,d.name,d.contactName||null,d.email||null,d.phone||null,JSON.stringify(d.billingAddress||{}),d.notes||null,d.status||'active',req.user.id]); res.status(201).json({ data: { id, ...d } }); }));
app.patch('/api/clients/:id', asyncRoute(async (req, res) => { const d = validate(clientInput.partial(), req.body); const columns = { name:'name',contactName:'contact_name',email:'email',phone:'phone',billingAddress:'billing_address',notes:'notes',status:'status' }; const values = Object.entries(d); if (!values.length) return res.status(400).json({ error:'No fields supplied.' }); const set = values.map(([key]) => `\`${columns[key]}\`=?`).join(','); const args = values.map(([key,value]) => key==='billingAddress'?JSON.stringify(value):value); const [result] = await pool.query(`UPDATE clients SET ${set} WHERE id=?`, [...args,req.params.id]); if (!result.affectedRows) return notFound(res,'Client'); res.json({ data: { id:req.params.id,...d } }); }));
app.delete('/api/clients/:id', asyncRoute(async (req, res) => { const [result] = await pool.query('DELETE FROM clients WHERE id=?',[req.params.id]); if (!result.affectedRows) return notFound(res,'Client'); res.status(204).end(); }));

const projectInput = z.object({ clientId:z.uuid(), name:z.string().trim().min(2).max(220), status:z.enum(['planning','in_progress','at_risk','on_hold','completed']).optional(), progress:z.number().int().min(0).max(100).optional(), dueDate:z.iso.date().nullable().optional(), contractValue:z.number().nonnegative().max(99999999999).optional(), category:z.string().max(100).optional().nullable(), ownerId:z.uuid().nullable().optional(), notes:z.string().max(20000).optional().nullable() });
app.get('/api/projects', asyncRoute(async (req, res) => { const [rows] = await pool.query('SELECT p.*,c.name AS client_name,project_owner.name AS owner_name,creator.name AS created_by_name FROM projects p JOIN clients c ON c.id=p.client_id LEFT JOIN users project_owner ON project_owner.id=p.owner_id LEFT JOIN users creator ON creator.id=p.created_by ORDER BY p.updated_at DESC'); const data=await Promise.all(rows.map(async row=>({...row,noteEntries:(await pool.query("SELECT n.id,n.body AS text,COALESCE(u.name,'Team member') AS author_name,n.created_at FROM project_notes n LEFT JOIN users u ON u.id=n.author_id WHERE n.project_id=? ORDER BY n.created_at DESC",[row.id]))[0]})));res.json({ data }); }));
app.get('/api/projects/:id', asyncRoute(async (req, res) => { const [rows] = await pool.query('SELECT * FROM projects WHERE id=?',[req.params.id]); return rows[0]?res.json({data:rows[0]}):notFound(res,'Project'); }));
app.post('/api/projects', asyncRoute(async (req, res) => { const d=validate(projectInput,req.body); const id=randomUUID(); await pool.query('INSERT INTO projects (id,client_id,name,status,progress,due_date,contract_value,category,owner_id,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)',[id,d.clientId,d.name,d.status||'planning',d.progress||0,d.dueDate||null,d.contractValue||0,d.category||null,d.ownerId||null,d.notes||null,req.user.id]); res.status(201).json({data:{id,...d}}); }));
app.patch('/api/projects/:id', asyncRoute(async (req, res) => { const d=validate(projectInput.partial(),req.body); const columns={clientId:'client_id',name:'name',status:'status',progress:'progress',dueDate:'due_date',contractValue:'contract_value',category:'category',ownerId:'owner_id',notes:'notes'}; const entries=Object.entries(d); if(!entries.length)return res.status(400).json({error:'No fields supplied.'}); const [result]=await pool.query(`UPDATE projects SET ${entries.map(([k])=>`${columns[k]}=?`).join(',')} WHERE id=?`,[...entries.map(([,v])=>v),req.params.id]); if(!result.affectedRows)return notFound(res,'Project'); res.json({data:{id:req.params.id,...d}}); }));
app.delete('/api/projects/:id', asyncRoute(async (req,res)=>{const [result]=await pool.query('DELETE FROM projects WHERE id=?',[req.params.id]);if(!result.affectedRows)return notFound(res,'Project');res.status(204).end();}));

const itemArray = z.array(z.object({ description:z.string().trim().min(1).max(500), quantity:z.number().positive().max(1000000), unitPrice:z.number().nonnegative().max(999999999), discountAmount:z.number().nonnegative().max(999999999).default(0) })).min(1).max(100);
function calculate(items) { let subtotal=0,discountTotal=0; const lines=items.map((item,position)=>{if(item.discountAmount>item.unitPrice)throw Object.assign(new Error('Discount per unit cannot exceed unit price.'),{status:400});const gross=Math.round(item.quantity*item.unitPrice*100)/100;const discount=Math.round(item.quantity*item.discountAmount*100)/100;const total=Math.round((gross-discount)*100)/100;subtotal+=gross;discountTotal+=discount;return {...item,position,lineTotal:total};});return {lines,subtotal:Math.round(subtotal*100)/100,discountTotal:Math.round(discountTotal*100)/100,total:Math.round((subtotal-discountTotal)*100)/100}; }
async function insertItems(conn, table, fk, id, lines) { for (const item of lines) await conn.query(`INSERT INTO ${table} (id,${fk},description,quantity,unit_price,discount_per_unit,line_total,position) VALUES (?,?,?,?,?,?,?,?)`,[randomUUID(),id,item.description,item.quantity,item.unitPrice,item.discountAmount,item.lineTotal,item.position]); }
async function hydrateDocument(table, itemTable, fk, id) { const [rows]=await pool.query(`SELECT * FROM ${table} WHERE id=?`,[id]);if(!rows[0])return null;const [items]=await pool.query(`SELECT * FROM ${itemTable} WHERE ${fk}=? ORDER BY position`,[id]);return {...rows[0],items}; }
async function getOrCreateClient(conn,name,email,actorId){let [rows]=await conn.query('SELECT id FROM clients WHERE LOWER(name)=LOWER(?) LIMIT 1 FOR UPDATE',[name]);if(rows[0]){if(email)await conn.query('UPDATE clients SET email=? WHERE id=?',[email,rows[0].id]);return rows[0].id;}const id=randomUUID();await conn.query("INSERT INTO clients (id,name,email,status,created_by) VALUES (?,?,?,'active',?)",[id,name,email||null,actorId]);return id;}
async function getOrCreateProject(conn,clientId,name,value,actorId){if(!name||name==='No project linked')return null;const [rows]=await conn.query('SELECT id FROM projects WHERE client_id=? AND LOWER(name)=LOWER(?) LIMIT 1 FOR UPDATE',[clientId,name]);if(rows[0])return rows[0].id;const id=randomUUID();await conn.query("INSERT INTO projects (id,client_id,name,status,progress,contract_value,category,created_by) VALUES (?,?,?,'planning',0,?,'Creative services',?)",[id,clientId,name,value,actorId]);return id;}

const proposalInput=z.object({clientId:z.uuid(),projectId:z.uuid().nullable().optional(),title:z.string().trim().min(2).max(220),status:z.enum(['draft','sent','viewed','accepted','declined','expired']).optional(),validUntil:z.iso.date().nullable().optional(),notes:z.string().max(20000).optional().nullable(),terms:z.string().max(20000).optional().nullable(),items:itemArray});
app.get('/api/proposals',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT * FROM proposals ORDER BY created_at DESC');const data=await Promise.all(rows.map(async(row)=>({...row,items:(await pool.query('SELECT * FROM proposal_items WHERE proposal_id=? ORDER BY position',[row.id]))[0]})));res.json({data});}));
app.get('/api/proposals/:id',asyncRoute(async(req,res)=>{const data=await hydrateDocument('proposals','proposal_items','proposal_id',req.params.id);return data?res.json({data}):notFound(res,'Proposal');}));
app.post('/api/proposals',asyncRoute(async(req,res)=>{const d=validate(proposalInput,req.body);const {lines,subtotal,discountTotal,total}=calculate(d.items);const id=randomUUID();const [counter]=await pool.query('SELECT COUNT(*) AS total FROM proposals');const number=`QUO-${String(265+counter[0].total).padStart(4,'0')}`;await transaction(async conn=>{await conn.query('INSERT INTO proposals (id,proposal_number,client_id,project_id,title,status,valid_until,subtotal,discount_total,total,notes,terms,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',[id,number,d.clientId,d.projectId||null,d.title,d.status||'draft',d.validUntil||null,subtotal,discountTotal,total,d.notes||null,d.terms||null,req.user.id]);await insertItems(conn,'proposal_items','proposal_id',id,lines);});res.status(201).json({data:await hydrateDocument('proposals','proposal_items','proposal_id',id)});}));
app.patch('/api/proposals/:id',asyncRoute(async(req,res)=>{const d=validate(proposalInput.partial().extend({items:itemArray.optional()}),req.body);const current=await hydrateDocument('proposals','proposal_items','proposal_id',req.params.id);if(!current)return notFound(res,'Proposal');const fields={clientId:'client_id',projectId:'project_id',title:'title',status:'status',validUntil:'valid_until',notes:'notes',terms:'terms'};await transaction(async conn=>{const entries=Object.entries(d).filter(([k])=>k!=='items');if(entries.length)await conn.query(`UPDATE proposals SET ${entries.map(([k])=>`${fields[k]}=?`).join(',')} WHERE id=?`,[...entries.map(([,v])=>v),req.params.id]);if(d.items){const c=calculate(d.items);await conn.query('UPDATE proposals SET subtotal=?,discount_total=?,total=? WHERE id=?',[c.subtotal,c.discountTotal,c.total,req.params.id]);await conn.query('DELETE FROM proposal_items WHERE proposal_id=?',[req.params.id]);await insertItems(conn,'proposal_items','proposal_id',req.params.id,c.lines);}});res.json({data:await hydrateDocument('proposals','proposal_items','proposal_id',req.params.id)});}));
app.delete('/api/proposals/:id',asyncRoute(async(req,res)=>{const [result]=await pool.query('DELETE FROM proposals WHERE id=?',[req.params.id]);if(!result.affectedRows)return notFound(res,'Proposal');res.status(204).end();}));

app.post('/api/proposals/from-ui',asyncRoute(async(req,res)=>{const d=validate(z.object({client:z.string().trim().min(2).max(200),project:z.string().max(220).optional(),title:z.string().trim().min(2).max(220),validUntil:z.iso.date().nullable().optional(),notes:z.string().max(20000).optional(),terms:z.string().max(20000).optional(),email:z.email().max(254).optional().or(z.literal('')),items:itemArray}),req.body);const c=calculate(d.items);const id=randomUUID(),number=`QUO-${Date.now()}`;await transaction(async conn=>{const clientId=await getOrCreateClient(conn,d.client,d.email,req.user.id);const projectId=await getOrCreateProject(conn,clientId,d.project,c.total,req.user.id);await conn.query('INSERT INTO proposals (id,proposal_number,client_id,project_id,title,status,valid_until,subtotal,discount_total,total,notes,terms,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',[id,number,clientId,projectId,d.title,'draft',d.validUntil||null,c.subtotal,c.discountTotal,c.total,d.notes||null,d.terms||null,req.user.id]);await insertItems(conn,'proposal_items','proposal_id',id,c.lines);});const row=await hydrateDocument('proposals','proposal_items','proposal_id',id);res.status(201).json({data:row});}));

const invoiceInput=z.object({clientId:z.uuid(),projectId:z.uuid().nullable().optional(),proposalId:z.uuid().nullable().optional(),title:z.string().trim().min(2).max(220),status:z.enum(['draft','sent','partially_paid','paid','overdue','void']).optional(),issueDate:z.iso.date().optional(),dueDate:z.iso.date().nullable().optional(),depositAmount:z.number().min(0).optional(),notes:z.string().max(20000).optional().nullable(),items:itemArray});
app.get('/api/invoices',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT * FROM invoices ORDER BY created_at DESC');const data=await Promise.all(rows.map(async(row)=>({...row,items:(await pool.query('SELECT * FROM invoice_items WHERE invoice_id=? ORDER BY position',[row.id]))[0]})));res.json({data});}));
app.get('/api/invoices/:id',asyncRoute(async(req,res)=>{const data=await hydrateDocument('invoices','invoice_items','invoice_id',req.params.id);return data?res.json({data}):notFound(res,'Invoice');}));
app.post('/api/invoices',asyncRoute(async(req,res)=>{const d=validate(invoiceInput,req.body);const {lines,subtotal,discountTotal,total}=calculate(d.items);const id=randomUUID();const [counter]=await pool.query('SELECT COUNT(*) AS total FROM invoices');const number=`INV-${1088+counter[0].total}`;const issueDate=d.issueDate||new Date().toISOString().slice(0,10);await transaction(async conn=>{await conn.query('INSERT INTO invoices (id,invoice_number,client_id,project_id,proposal_id,title,status,issue_date,due_date,subtotal,discount_total,total,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',[id,number,d.clientId,d.projectId||null,d.proposalId||null,d.title,d.status||'draft',issueDate,d.dueDate||null,subtotal,discountTotal,total,d.notes||null,req.user.id]);await insertItems(conn,'invoice_items','invoice_id',id,lines);});res.status(201).json({data:await hydrateDocument('invoices','invoice_items','invoice_id',id)});}));
app.patch('/api/invoices/:id',asyncRoute(async(req,res)=>{const d=validate(invoiceInput.partial().extend({items:itemArray.optional()}),req.body);const current=await hydrateDocument('invoices','invoice_items','invoice_id',req.params.id);if(!current)return notFound(res,'Invoice');const fields={clientId:'client_id',projectId:'project_id',proposalId:'proposal_id',title:'title',status:'status',issueDate:'issue_date',dueDate:'due_date',notes:'notes'};await transaction(async conn=>{const entries=Object.entries(d).filter(([k])=>k!=='items');if(entries.length)await conn.query(`UPDATE invoices SET ${entries.map(([k])=>`${fields[k]}=?`).join(',')} WHERE id=?`,[...entries.map(([,v])=>v),req.params.id]);if(d.items){const c=calculate(d.items);await conn.query('UPDATE invoices SET subtotal=?,discount_total=?,total=? WHERE id=?',[c.subtotal,c.discountTotal,c.total,req.params.id]);await conn.query('DELETE FROM invoice_items WHERE invoice_id=?',[req.params.id]);await insertItems(conn,'invoice_items','invoice_id',req.params.id,c.lines);}});res.json({data:await hydrateDocument('invoices','invoice_items','invoice_id',req.params.id)});}));
app.delete('/api/invoices/:id',asyncRoute(async(req,res)=>{const [result]=await pool.query('DELETE FROM invoices WHERE id=?',[req.params.id]);if(!result.affectedRows)return notFound(res,'Invoice');res.status(204).end();}));

app.post('/api/invoices/from-ui',asyncRoute(async(req,res)=>{const d=validate(z.object({client:z.string().trim().min(2).max(200),project:z.string().max(220).optional(),title:z.string().trim().min(2).max(220),issueDate:z.iso.date().optional(),dueDate:z.iso.date().nullable().optional(),depositAmount:z.number().min(0).optional().default(0),notes:z.string().max(20000).optional(),email:z.email().max(254),items:itemArray}),req.body);const c=calculate(d.items);if(d.depositAmount>c.total)return res.status(400).json({error:'The deposit cannot be greater than the invoice total.'});const id=randomUUID(),number=`INV-${Date.now()}`,issueDate=d.issueDate||new Date().toISOString().slice(0,10),status=d.depositAmount>=c.total&&c.total>0?'paid':d.depositAmount>0?'partially_paid':'draft';await transaction(async conn=>{const clientId=await getOrCreateClient(conn,d.client,d.email,req.user.id);const projectId=await getOrCreateProject(conn,clientId,d.project,c.total,req.user.id);await conn.query('INSERT INTO invoices (id,invoice_number,client_id,project_id,title,status,issue_date,due_date,subtotal,discount_total,total,deposit_amount,paid_total,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',[id,number,clientId,projectId,d.title,status,issueDate,d.dueDate||null,c.subtotal,c.discountTotal,c.total,d.depositAmount,d.depositAmount,d.notes||null,req.user.id]);await insertItems(conn,'invoice_items','invoice_id',id,c.lines);if(d.depositAmount>0)await conn.query('INSERT INTO payments (id,invoice_id,amount,currency,method,status,provider_reference,paid_at) VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)',[randomUUID(),id,d.depositAmount,activeStripeCurrency,'other','succeeded',`deposit:${id}`]);});res.status(201).json({data:await hydrateDocument('invoices','invoice_items','invoice_id',id)});}));

function buildInvoicePdf(invoice, client, items) {
  return new Promise(async (resolve, reject) => {
    try {
      const doc = new PDFDocument({ size: 'A4', margin: 48, info: { Title: `${invoice.invoice_number} ${invoice.title}`, Author: 'Plenus Design' } });
      const chunks = [];
      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);
      try { doc.image(fileURLToPath(new URL('../public/plenus-horizontal.png', import.meta.url)), 48, 35, { fit: [175, 55] }); } catch {}
      doc.font('Helvetica-Bold').fontSize(23).fillColor('#273426').text('INVOICE', 48, 108);
      doc.font('Helvetica').fontSize(10).fillColor('#60705e').text(invoice.invoice_number, 48, 139);
      doc.moveTo(48, 160).lineTo(547, 160).lineWidth(2).strokeColor('#b8df4b').stroke();
      doc.fontSize(8).fillColor('#718071').text('BILL TO', 48, 178).text('INVOICE DETAILS', 315, 178);
      doc.font('Helvetica-Bold').fontSize(11).fillColor('#344233').text(client.name, 48, 193);
      if (client.contact_name) doc.font('Helvetica').fontSize(9).fillColor('#596457').text(client.contact_name, 48, 208);
      if (client.email) doc.text(client.email, 48, 221);
      doc.font('Helvetica').fontSize(9).fillColor('#596457').text(`Issue date: ${new Date(invoice.issue_date).toLocaleDateString()}`, 315, 193).text(`Due date: ${invoice.due_date ? new Date(invoice.due_date).toLocaleDateString() : 'Not set'}`, 315, 208);
      doc.font('Helvetica-Bold').fontSize(12).fillColor('#344233').text(invoice.title, 48, 250, { width: 499 });
      const top = 280;
      doc.rect(48, top, 499, 25).fill('#edf1ea');
      doc.font('Helvetica-Bold').fontSize(8).fillColor('#60705e').text('DESCRIPTION', 55, top + 8).text('QTY', 340, top + 8, { width: 35, align: 'right' }).text('UNIT', 385, top + 8, { width: 68, align: 'right' }).text('AMOUNT', 457, top + 8, { width: 82, align: 'right' });
      let y = top + 35;
      for (const item of items) {
        const lineHeight = Math.max(27, doc.heightOfString(item.description, { width: 270 }) + 12);
        doc.font('Helvetica').fontSize(9).fillColor('#4c594c').text(item.description, 55, y, { width: 270 }).text(String(item.quantity), 340, y, { width: 35, align: 'right' }).text(`$${Number(item.unit_price).toFixed(2)}${Number(item.discount_per_unit) ? ` (−$${Number(item.discount_per_unit).toFixed(2)})` : ''}`, 385, y, { width: 68, align: 'right' }).text(`$${Number(item.line_total).toFixed(2)}`, 457, y, { width: 82, align: 'right' });
        y += lineHeight;
        doc.moveTo(48, y - 3).lineTo(547, y - 3).lineWidth(.5).strokeColor('#e1e6dd').stroke();
      }
      y = Math.max(y + 24, 420);
      doc.font('Helvetica').fontSize(9).fillColor('#718071').text('Subtotal', 340, y, { width: 120 }).text(`$${Number(invoice.subtotal).toFixed(2)}`, 462, y, { width: 85, align: 'right' });
      y += 17;
      if (Number(invoice.discount_total)) { doc.text('Discounts', 340, y, { width: 120 }).text(`−$${Number(invoice.discount_total).toFixed(2)}`, 462, y, { width: 85, align: 'right' }); y += 17; }
      if (Number(invoice.tax_total)) { doc.text('Tax', 340, y, { width: 120 }).text(`$${Number(invoice.tax_total).toFixed(2)}`, 462, y, { width: 85, align: 'right' }); y += 17; }
      doc.moveTo(340, y).lineTo(547, y).strokeColor('#dce2d8').stroke();
      const deposit = Number(invoice.deposit_amount || 0);
      const paid = Number(invoice.paid_total || 0);
      const additionalPayments = Math.max(0, paid - deposit);
      const balance = Math.max(0, Number(invoice.total) - paid);
      y += 9;
      doc.font('Helvetica-Bold').fontSize(10).fillColor('#33442d').text('Invoice total', 340, y, { width: 120 }).text(`$${Number(invoice.total).toFixed(2)}`, 462, y, { width: 85, align: 'right' });
      y += 17;
      if (deposit > 0) { doc.font('Helvetica').fontSize(9).fillColor('#718071').text('Deposit received', 340, y, { width: 120 }).text(`−$${deposit.toFixed(2)}`, 462, y, { width: 85, align: 'right' }); y += 16; }
      if (additionalPayments > 0) { doc.text('Additional payments', 340, y, { width: 120 }).text(`−$${additionalPayments.toFixed(2)}`, 462, y, { width: 85, align: 'right' }); y += 16; }
      doc.moveTo(340, y).lineTo(547, y).strokeColor('#dce2d8').stroke();
      doc.font('Helvetica-Bold').fontSize(11).fillColor('#33442d').text('Balance due', 340, y + 8, { width: 120 }).text(`$${balance.toFixed(2)}`, 462, y + 8, { width: 85, align: 'right' });
      if (invoice.notes) doc.font('Helvetica-Bold').fontSize(8).fillColor('#718071').text('ADDITIONAL NOTES', 48, y + 58).font('Helvetica').fontSize(9).fillColor('#596457').text(invoice.notes, 48, y + 72, { width: 499 });
      doc.font('Helvetica').fontSize(8).fillColor('#718071').text('Thank you for your business.', 48, 770, { width: 499, align: 'center' });
      doc.end();
    } catch (error) { reject(error); }
  });
}

app.post('/api/invoices/:id/payment-link',asyncRoute(async(req,res)=>{
  if(!activeStripeSecret)return res.status(503).json({error:'Connect Stripe in CRM settings or configure STRIPE_SECRET_KEY on the API server first.'});
  const record=await hydrateDocument('invoices','invoice_items','invoice_id',req.params.id);if(!record)return notFound(res,'Invoice');
  const [clientsForInvoice]=await pool.query('SELECT email FROM clients WHERE id=?',[record.client_id]);
  const stripe=new Stripe(activeStripeSecret);
  const appUrl=process.env.APP_URL||'http://localhost:5173';
  const balance=Math.max(0,Number(record.total)-Number(record.paid_total||0));if(balance<=0)return res.status(400).json({error:'This invoice has no remaining balance to collect.'});
  const session=await stripe.checkout.sessions.create({mode:'payment',client_reference_id:record.invoice_number,metadata:{invoice_id:record.id,invoice_number:record.invoice_number},customer_email:clientsForInvoice[0]?.email||undefined,success_url:`${appUrl}/?payment=success&invoice=${encodeURIComponent(record.invoice_number)}`,cancel_url:`${appUrl}/?payment=cancelled&invoice=${encodeURIComponent(record.invoice_number)}`,line_items:[{quantity:1,price_data:{currency:activeStripeCurrency.toLowerCase(),unit_amount:Math.round(balance*100),product_data:{name:`Balance due · ${record.invoice_number}`}}}]});
  await pool.query('UPDATE invoices SET stripe_checkout_session_id=?,stripe_payment_url=? WHERE id=?',[session.id,session.url,record.id]);
  res.status(201).json({url:session.url,sessionId:session.id});
}));

app.post('/api/stripe/payment-links',asyncRoute(async(req,res)=>{
  if(!activeStripeSecret)return res.status(503).json({error:'Connect Stripe in CRM settings or configure STRIPE_SECRET_KEY on the API server first.'});
  const d=validate(z.object({invoiceId:z.uuid()}),req.body);
  const record=await hydrateDocument('invoices','invoice_items','invoice_id',d.invoiceId);if(!record)return notFound(res,'Invoice');
  const [[clientRows]]=await Promise.all([pool.query('SELECT email FROM clients WHERE id=?',[record.client_id])]);
  const balance=Math.max(0,Number(record.total)-Number(record.paid_total||0));if(balance<=0)return res.status(400).json({error:'This invoice has no remaining balance to collect.'});
  const appUrl=process.env.APP_URL||'http://localhost:5173';
  const stripe=new Stripe(activeStripeSecret);
  const session=await stripe.checkout.sessions.create({mode:'payment',client_reference_id:record.invoice_number,metadata:{invoice_id:record.id,invoice_number:record.invoice_number},customer_email:clientRows[0]?.email||undefined,success_url:`${appUrl}/?payment=success&invoice=${encodeURIComponent(record.invoice_number)}`,cancel_url:`${appUrl}/?payment=cancelled&invoice=${encodeURIComponent(record.invoice_number)}`,line_items:[{quantity:1,price_data:{currency:activeStripeCurrency.toLowerCase(),unit_amount:Math.round(balance*100),product_data:{name:`Balance due · ${record.invoice_number}`}}}]});
  await pool.query('UPDATE invoices SET stripe_checkout_session_id=?,stripe_payment_url=? WHERE id=?',[session.id,session.url,record.id]);
  res.status(201).json({url:session.url,sessionId:session.id});
}));

app.post('/api/invoices/:id/send',asyncRoute(async(req,res)=>{
  const config=activeSmtpConfig;if(!config)return res.status(503).json({error:'Configure and test an SMTP account in CRM settings before sending invoices.'});
  const record=await hydrateDocument('invoices','invoice_items','invoice_id',req.params.id);if(!record)return notFound(res,'Invoice');
  const [[clientRows],[projectRows]]=await Promise.all([pool.query('SELECT * FROM clients WHERE id=?',[record.client_id]),record.project_id?pool.query('SELECT name FROM projects WHERE id=?',[record.project_id]):Promise.resolve([[]])]);
  const client=clientRows[0];if(!client?.email)return res.status(400).json({error:'Add an email address to this invoice client first.'});
  const pdf=await buildInvoicePdf(record,client,record.items);
  const transport=createSmtpTransport(config);
  const paymentLine=record.stripe_payment_url?`\nPay securely online: ${record.stripe_payment_url}\n`:'';
  const project=projectRows[0]?.name;
  const deposit=Number(record.deposit_amount||0),paid=Number(record.paid_total||0),balance=Math.max(0,Number(record.total)-paid);const result=await transport.sendMail({from:`${config.fromName} <${config.fromEmail}>`,replyTo:config.replyTo||undefined,to:client.email,subject:`Invoice ${record.invoice_number}: ${record.title}`,text:`Hello ${client.contact_name||client.name},\n\nPlease find invoice ${record.invoice_number} for ${record.title} attached.${project?`\nProject: ${project}`:''}\nInvoice total: $${Number(record.total).toFixed(2)}${deposit>0?`\nDeposit received: $${deposit.toFixed(2)}`:''}\nBalance due: $${balance.toFixed(2)}${paymentLine}\nThank you,\nPlenus Design`,attachments:[{filename:`${record.invoice_number}.pdf`,content:pdf,contentType:'application/pdf'}]});
  await pool.query("UPDATE invoices SET status='sent' WHERE id=? AND status='draft'",[record.id]);
  res.json({sent:true,messageId:result.messageId,to:client.email});
}));

const taskInput=z.object({projectId:z.uuid().nullable().optional(),title:z.string().trim().min(2).max(220),description:z.string().max(20000).optional().nullable(),status:z.enum(['todo','in_progress','in_review','done','blocked']).optional(),priority:z.enum(['low','medium','high','urgent']).optional(),dueDate:z.iso.date().nullable().optional(),assignedTo:z.uuid().nullable().optional()});
app.get('/api/tasks',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT t.*,p.name AS project_name,u.name AS assignee_name FROM tasks t LEFT JOIN projects p ON p.id=t.project_id LEFT JOIN users u ON u.id=t.assigned_to ORDER BY t.due_date IS NULL,t.due_date,t.created_at DESC');res.json({data:rows});}));
app.post('/api/tasks',asyncRoute(async(req,res)=>{const d=validate(taskInput,req.body);const id=randomUUID();await pool.query('INSERT INTO tasks (id,project_id,title,description,status,priority,due_date,assigned_to,created_by) VALUES (?,?,?,?,?,?,?,?,?)',[id,d.projectId||null,d.title,d.description||null,d.status||'todo',d.priority||'medium',d.dueDate||null,d.assignedTo||null,req.user.id]);res.status(201).json({data:{id,...d}});}));
app.patch('/api/tasks/:id',asyncRoute(async(req,res)=>{const d=validate(taskInput.partial(),req.body);const fields={projectId:'project_id',title:'title',description:'description',status:'status',priority:'priority',dueDate:'due_date',assignedTo:'assigned_to'};const entries=Object.entries(d);if(!entries.length)return res.status(400).json({error:'No fields supplied.'});const [result]=await pool.query(`UPDATE tasks SET ${entries.map(([k])=>`${fields[k]}=?`).join(',')} WHERE id=?`,[...entries.map(([,v])=>v),req.params.id]);if(!result.affectedRows)return notFound(res,'Task');res.json({data:{id:req.params.id,...d}});}));
app.delete('/api/tasks/:id',asyncRoute(async(req,res)=>{const [result]=await pool.query('DELETE FROM tasks WHERE id=?',[req.params.id]);if(!result.affectedRows)return notFound(res,'Task');res.status(204).end();}));

const vendorInput=z.object({name:z.string().trim().min(2).max(220),vendorType:z.enum(['vendor','subcontractor']).optional(),contactName:z.string().max(160).nullable().optional(),email:z.email().max(254).nullable().optional(),phone:z.string().max(40).nullable().optional(),notes:z.string().max(20000).nullable().optional(),status:z.enum(['active','inactive']).optional()});
app.get('/api/vendors',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT * FROM vendors WHERE (? IS NULL OR vendor_type=?) ORDER BY name',[req.query.type||null,req.query.type||null]);res.json({data:rows});}));
app.post('/api/vendors',asyncRoute(async(req,res)=>{const d=validate(vendorInput,req.body);const type=d.vendorType||'vendor';const [existing]=await pool.query('SELECT id FROM vendors WHERE LOWER(name)=LOWER(?) AND vendor_type=? LIMIT 1',[d.name,type]);if(existing.length)return res.status(409).json({error:`A ${type} with this name already exists.`});const id=randomUUID();await pool.query('INSERT INTO vendors (id,name,vendor_type,contact_name,email,phone,notes,status) VALUES (?,?,?,?,?,?,?,?)',[id,d.name,type,d.contactName||null,d.email||null,d.phone||null,d.notes||null,d.status||'active']);res.status(201).json({data:{id,...d,vendorType:type}});}));
app.patch('/api/vendors/:id',asyncRoute(async(req,res)=>{const d=validate(vendorInput.partial(),req.body);const fields={name:'name',vendorType:'vendor_type',contactName:'contact_name',email:'email',phone:'phone',notes:'notes',status:'status'};const entries=Object.entries(d);if(!entries.length)return res.status(400).json({error:'No fields supplied.'});const [result]=await pool.query(`UPDATE vendors SET ${entries.map(([k])=>`${fields[k]}=?`).join(',')} WHERE id=?`,[...entries.map(([,v])=>v),req.params.id]);if(!result.affectedRows)return notFound(res,'Vendor');res.json({data:{id:req.params.id,...d}});}));

const scheduleInput=z.object({projectId:z.uuid().nullable().optional(),title:z.string().trim().min(2).max(220),eventType:z.string().max(80).optional(),startsAt:z.iso.datetime(),endsAt:z.iso.datetime().nullable().optional(),location:z.string().max(255).nullable().optional(),notes:z.string().max(20000).nullable().optional(),assignedTo:z.uuid().nullable().optional()});
const scheduleSqlDate=value=>value?new Date(value).toISOString().slice(0,19).replace('T',' '):null;
app.get('/api/schedule',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT * FROM schedule_events WHERE starts_at>=COALESCE(?,starts_at) AND starts_at<COALESCE(?,DATE_ADD(starts_at,INTERVAL 100 YEAR)) ORDER BY starts_at',[req.query.from||null,req.query.to||null]);res.json({data:rows});}));
app.post('/api/schedule',asyncRoute(async(req,res)=>{const d=validate(scheduleInput,req.body);const id=randomUUID();await pool.query('INSERT INTO schedule_events (id,project_id,title,event_type,starts_at,ends_at,location,notes,assigned_to,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)',[id,d.projectId||null,d.title,d.eventType||'event',scheduleSqlDate(d.startsAt),scheduleSqlDate(d.endsAt),d.location||null,d.notes||null,d.assignedTo||null,req.user.id]);res.status(201).json({data:{id,...d}});}));
app.patch('/api/schedule/:id',asyncRoute(async(req,res)=>{const d=validate(scheduleInput,req.body);const [result]=await pool.query('UPDATE schedule_events SET project_id=?,title=?,event_type=?,starts_at=?,ends_at=?,location=?,notes=?,assigned_to=? WHERE id=?',[d.projectId||null,d.title,d.eventType||'event',scheduleSqlDate(d.startsAt),scheduleSqlDate(d.endsAt),d.location||null,d.notes||null,d.assignedTo||null,req.params.id]);if(!result.affectedRows)return res.status(404).json({error:'Schedule event not found.'});res.json({data:{id:req.params.id,...d}});}));

const dailyLogInput=z.object({projectId:z.uuid(),logDate:z.iso.date(),title:z.string().trim().min(2).max(220),body:z.string().trim().min(1).max(20000),weather:z.string().max(100).nullable().optional()});
app.get('/api/daily-logs',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT * FROM daily_logs WHERE (? IS NULL OR project_id=?) ORDER BY log_date DESC,created_at DESC',[req.query.projectId||null,req.query.projectId||null]);res.json({data:rows});}));
app.post('/api/daily-logs',asyncRoute(async(req,res)=>{const d=validate(dailyLogInput,req.body);const id=randomUUID();await pool.query('INSERT INTO daily_logs (id,project_id,log_date,title,body,weather,created_by) VALUES (?,?,?,?,?,?,?)',[id,d.projectId,d.logDate,d.title,d.body,d.weather||null,req.user.id]);res.status(201).json({data:{id,...d}});}));

const changeOrderInput=z.object({projectId:z.uuid(),title:z.string().trim().min(2).max(220),description:z.string().max(20000).optional().nullable(),amount:z.number().min(-999999999).max(999999999),status:z.enum(['draft','submitted','approved','declined']).optional(),scheduleImpactDays:z.number().int().min(-3650).max(3650).optional()});
app.get('/api/change-orders',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT co.*,p.name AS project_name FROM change_orders co LEFT JOIN projects p ON p.id=co.project_id ORDER BY co.created_at DESC');res.json({data:rows});}));
app.post('/api/change-orders',asyncRoute(async(req,res)=>{const d=validate(changeOrderInput,req.body);const id=randomUUID();const [counter]=await pool.query('SELECT COUNT(*) AS total FROM change_orders');const number=`CO-${String(4+counter[0].total).padStart(4,'0')}`;await pool.query('INSERT INTO change_orders (id,change_number,project_id,title,description,amount,status,schedule_impact_days,created_by) VALUES (?,?,?,?,?,?,?,?,?)',[id,number,d.projectId,d.title,d.description||null,d.amount,d.status||'draft',d.scheduleImpactDays||0,req.user.id]);res.status(201).json({data:{id,changeNumber:number,...d}});}));
app.patch('/api/change-orders/:id',asyncRoute(async(req,res)=>{const d=validate(z.object({status:z.enum(['draft','submitted','approved','declined'])}),req.body);const [result]=await pool.query('UPDATE change_orders SET status=? WHERE id=?',[d.status,req.params.id]);if(!result.affectedRows)return notFound(res,'Change order');res.json({data:{id:req.params.id,...d}});}));

const jobCostInput=z.object({projectId:z.uuid(),title:z.string().trim().min(2).max(220),category:z.enum(['labor','materials','equipment','travel','subcontractor','other']).default('other'),vendor:z.string().trim().max(220).nullable().optional(),amount:z.number().positive().max(999999999),incurredAt:z.iso.date(),notes:z.string().max(20000).nullable().optional()});
app.get('/api/job-costs',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT jc.*,p.name AS project_name FROM job_costs jc JOIN projects p ON p.id=jc.project_id ORDER BY jc.incurred_at DESC,jc.created_at DESC');res.json({data:rows});}));
app.post('/api/job-costs',asyncRoute(async(req,res)=>{const d=validate(jobCostInput,req.body);const id=randomUUID();await pool.query('INSERT INTO job_costs (id,project_id,title,category,vendor,amount,incurred_at,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?)',[id,d.projectId,d.title,d.category,d.vendor||null,d.amount,d.incurredAt,d.notes||null,req.user.id]);res.status(201).json({data:{id,...d}});}));

const poInput=z.object({vendorId:z.uuid().nullable().optional(),vendorName:z.string().trim().min(2).max(220).optional(),projectId:z.uuid().nullable().optional(),status:z.enum(['draft','ordered','in_transit','received','cancelled']).optional(),orderedAt:z.iso.date().nullable().optional(),expectedAt:z.iso.date().nullable().optional(),notes:z.string().max(20000).nullable().optional(),items:z.array(z.object({description:z.string().trim().min(1).max(500),quantity:z.number().positive(),unitPrice:z.number().nonnegative()})).min(1).max(100)});
app.get('/api/purchase-orders',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT po.*,p.name AS project_name,v.name AS vendor_name FROM purchase_orders po LEFT JOIN projects p ON p.id=po.project_id LEFT JOIN vendors v ON v.id=po.vendor_id ORDER BY po.created_at DESC');const data=await Promise.all(rows.map(async(row)=>{const [items]=await pool.query('SELECT description,quantity,unit_price,line_total FROM purchase_order_items WHERE purchase_order_id=? ORDER BY id',[row.id]);return {...row,items};}));res.json({data});}));
app.post('/api/purchase-orders',asyncRoute(async(req,res)=>{const d=validate(poInput,req.body);if(!d.vendorId&&!d.vendorName)return res.status(400).json({error:'Choose a vendor or enter a new vendor name.'});let vendorId=d.vendorId||'';let vendorName=d.vendorName||'';if(vendorId){const [vendorRows]=await pool.query("SELECT id,name FROM vendors WHERE id=? AND vendor_type='vendor' AND status='active' LIMIT 1",[vendorId]);if(!vendorRows[0])return res.status(400).json({error:'Choose an active vendor from the vendor directory.'});vendorName=String(vendorRows[0].name);}const id=randomUUID();const [counter]=await pool.query("SELECT COALESCE(MAX(CAST(SUBSTRING(po_number,4) AS UNSIGNED)),0) AS total FROM purchase_orders");const number=`PO-${String(Number(counter[0].total)+1).padStart(4,'0')}`;const items=d.items.map(item=>({...item,lineTotal:Math.round(item.quantity*item.unitPrice*100)/100}));const total=items.reduce((sum,item)=>sum+item.lineTotal,0);await transaction(async conn=>{if(!vendorId){const [vendors]=await conn.query("SELECT id FROM vendors WHERE LOWER(name)=LOWER(?) AND vendor_type='vendor' AND status='active' LIMIT 1",[vendorName]);vendorId=vendors[0]?.id||randomUUID();if(!vendors[0])await conn.query("INSERT INTO vendors (id,name,vendor_type,status) VALUES (?,?,'vendor','active')",[vendorId,vendorName]);}await conn.query('INSERT INTO purchase_orders (id,po_number,vendor_id,project_id,status,ordered_at,expected_at,total,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)',[id,number,vendorId,d.projectId||null,d.status||'draft',d.orderedAt||null,d.expectedAt||null,total,d.notes||null,req.user.id]);for(const item of items)await conn.query('INSERT INTO purchase_order_items (id,purchase_order_id,description,quantity,unit_price,line_total) VALUES (?,?,?,?,?,?)',[randomUUID(),id,item.description,item.quantity,item.unitPrice,item.lineTotal]);});res.status(201).json({data:{id,number,total,items,vendorId,vendorName,projectId:d.projectId||null,status:d.status||'draft',orderedAt:d.orderedAt||null,expectedAt:d.expectedAt||null,notes:d.notes||null}});}));
app.patch('/api/purchase-orders/:id',asyncRoute(async(req,res)=>{const d=validate(z.object({status:z.enum(['draft','ordered','in_transit','received','cancelled'])}),req.body);const [result]=await pool.query('UPDATE purchase_orders SET status=? WHERE id=?',[d.status,req.params.id]);if(!result.affectedRows)return notFound(res,'Purchase order');res.json({data:{id:req.params.id,...d}});}));

app.get('/api/payments',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT p.*,i.invoice_number,c.name AS client_name FROM payments p JOIN invoices i ON i.id=p.invoice_id JOIN clients c ON c.id=i.client_id ORDER BY p.created_at DESC');res.json({data:rows});}));
app.post('/api/payments',asyncRoute(async(req,res)=>{const d=validate(z.object({invoiceId:z.uuid(),amount:z.number().positive().max(999999999),currency:z.string().length(3).default('USD'),method:z.enum(['bank_transfer','cash','check','other']).default('other'),providerReference:z.string().max(255).nullable().optional(),paidAt:z.iso.datetime().optional()}),req.body);const id=randomUUID();await transaction(async conn=>{const [rows]=await conn.query('SELECT id,total,paid_total FROM invoices WHERE id=? FOR UPDATE',[d.invoiceId]);if(!rows[0])throw Object.assign(new Error('Invoice not found.'),{status:404});const invoice=rows[0];const paid=Math.round((Number(invoice.paid_total)+d.amount)*100)/100;await conn.query("INSERT INTO payments (id,invoice_id,amount,currency,method,status,provider_reference,paid_at) VALUES (?,?,?,?,?,'succeeded',?,?)",[id,d.invoiceId,d.amount,d.currency.toLowerCase(),d.method,d.providerReference||null,d.paidAt||new Date()]);await conn.query('UPDATE invoices SET paid_total=?,status=? WHERE id=?',[paid,paid>=Number(invoice.total)?'paid':'partially_paid',invoice.id]);});res.status(201).json({data:{id,...d,status:'succeeded'}});}));

app.get('/api/audit-log',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const [rows]=await pool.query('SELECT a.*,u.name AS actor_name FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 500');res.json({data:rows});}));

app.post('/api/projects/:id/notes',asyncRoute(async(req,res)=>{const body=validate(z.object({body:z.string().trim().min(1).max(20000)}),req.body);const [rows]=await pool.query('SELECT id FROM projects WHERE id=?',[req.params.id]);if(!rows[0])return notFound(res,'Project');const id=randomUUID();await pool.query('INSERT INTO project_notes (id,project_id,author_id,body) VALUES (?,?,?,?)',[id,req.params.id,req.user.id,body.body]);res.status(201).json({data:{id,projectId:req.params.id,authorId:req.user.id,...body}});}));
app.get('/api/projects/:id/notes',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT n.*,u.name AS author_name FROM project_notes n LEFT JOIN users u ON u.id=n.author_id WHERE n.project_id=? ORDER BY n.created_at DESC',[req.params.id]);res.json({data:rows});}));

const workspaceNoteInput=z.object({clientId:z.uuid().nullable().optional(),projectId:z.uuid().nullable().optional(),title:z.string().trim().min(2).max(220),body:z.string().trim().min(1).max(20000),visibility:z.enum(['internal','client']).optional()});
app.get('/api/notes',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT n.*,c.name AS client_name,p.name AS project_name,u.name AS author_name FROM workspace_notes n LEFT JOIN clients c ON c.id=n.client_id LEFT JOIN projects p ON p.id=n.project_id LEFT JOIN users u ON u.id=n.author_id ORDER BY n.updated_at DESC');res.json({data:rows});}));
app.post('/api/notes',asyncRoute(async(req,res)=>{const d=validate(workspaceNoteInput,req.body);const id=randomUUID();await pool.query('INSERT INTO workspace_notes (id,client_id,project_id,title,body,visibility,author_id) VALUES (?,?,?,?,?,?,?)',[id,d.clientId||null,d.projectId||null,d.title,d.body,d.visibility||'internal',req.user.id]);res.status(201).json({data:{id,...d}});}));
app.patch('/api/notes/:id',asyncRoute(async(req,res)=>{const d=validate(workspaceNoteInput.partial(),req.body);const fields={clientId:'client_id',projectId:'project_id',title:'title',body:'body',visibility:'visibility'};const entries=Object.entries(d);if(!entries.length)return res.status(400).json({error:'No fields supplied.'});const [result]=await pool.query(`UPDATE workspace_notes SET ${entries.map(([k])=>`${fields[k]}=?`).join(',')} WHERE id=? AND (author_id=? OR ? IN ('owner','admin'))`,[...entries.map(([,v])=>v),req.params.id,req.user.id,req.user.role]);if(!result.affectedRows)return notFound(res,'Note');res.json({data:{id:req.params.id,...d}});}));
app.delete('/api/notes/:id',asyncRoute(async(req,res)=>{const [result]=await pool.query("DELETE FROM workspace_notes WHERE id=? AND (author_id=? OR ? IN ('owner','admin'))",[req.params.id,req.user.id,req.user.role]);if(!result.affectedRows)return notFound(res,'Note');res.status(204).end();}));

const folderInput=z.object({clientId:z.uuid().nullable().optional(),projectId:z.uuid().nullable().optional(),parentId:z.uuid().nullable().optional(),name:z.string().trim().min(1).max(220)});
app.get('/api/folders',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT * FROM folders ORDER BY name');res.json({data:rows});}));
app.post('/api/folders',asyncRoute(async(req,res)=>{const d=validate(folderInput,req.body);const id=randomUUID();await pool.query('INSERT INTO folders (id,client_id,project_id,parent_id,name,created_by) VALUES (?,?,?,?,?,?)',[id,d.clientId||null,d.projectId||null,d.parentId||null,d.name,req.user.id]);res.status(201).json({data:{id,...d}});}));
app.delete('/api/folders/:id',asyncRoute(async(req,res)=>{const [result]=await pool.query('DELETE FROM folders WHERE id=?',[req.params.id]);if(!result.affectedRows)return notFound(res,'Folder');res.status(204).end();}));

const conversationInput=z.object({clientId:z.uuid().nullable().optional(),projectId:z.uuid().nullable().optional(),subject:z.string().trim().min(2).max(220),channel:z.enum(['internal','email','portal']).optional(),initialMessage:z.string().trim().max(20000).optional()});
app.get('/api/conversations',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT c.*,cl.name AS client_name,p.name AS project_name,(SELECT COUNT(*) FROM messages m WHERE m.conversation_id=c.id) AS message_count,(SELECT m.body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.sent_at DESC LIMIT 1) AS latest_message FROM conversations c LEFT JOIN clients cl ON cl.id=c.client_id LEFT JOIN projects p ON p.id=c.project_id ORDER BY c.updated_at DESC');res.json({data:rows});}));
app.post('/api/conversations',asyncRoute(async(req,res)=>{const d=validate(conversationInput,req.body);const id=randomUUID();await transaction(async conn=>{await conn.query('INSERT INTO conversations (id,client_id,project_id,subject,channel,created_by) VALUES (?,?,?,?,?,?)',[id,d.clientId||null,d.projectId||null,d.subject,d.channel||'internal',req.user.id]);if(d.initialMessage)await conn.query('INSERT INTO messages (id,conversation_id,sender_id,body) VALUES (?,?,?,?)',[randomUUID(),id,req.user.id,d.initialMessage]);});res.status(201).json({data:{id,...d}});}));
app.get('/api/conversations/:id/messages',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT m.*,u.name AS sender_name FROM messages m LEFT JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.sent_at',[req.params.id]);res.json({data:rows});}));
app.post('/api/conversations/:id/messages',asyncRoute(async(req,res)=>{const d=validate(z.object({body:z.string().trim().min(1).max(20000)}),req.body);const id=randomUUID();await transaction(async conn=>{const [rows]=await conn.query('SELECT id FROM conversations WHERE id=? FOR UPDATE',[req.params.id]);if(!rows[0])throw Object.assign(new Error('Conversation not found.'),{status:404});await conn.query('INSERT INTO messages (id,conversation_id,sender_id,body) VALUES (?,?,?,?)',[id,req.params.id,req.user.id,d.body]);await conn.query('UPDATE conversations SET updated_at=NOW() WHERE id=?',[req.params.id]);});res.status(201).json({data:{id,conversationId:req.params.id,senderId:req.user.id,...d}});}));

const uploadsDir=fileURLToPath(new URL('../storage/uploads/',import.meta.url));
const allowedMime=new Set(['application/pdf','image/png','image/jpeg','image/gif','image/webp','application/zip','application/postscript','application/vnd.adobe.illustrator','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet']);
app.post('/api/files',express.raw({type:'*/*',limit:'25mb'}),asyncRoute(async(req,res)=>{if(!Buffer.isBuffer(req.body)||!req.body.length)return res.status(400).json({error:'Upload a file in the request body.'});const mime=String(req.get('content-type')||'application/octet-stream').split(';')[0].toLowerCase();if(!allowedMime.has(mime))return res.status(415).json({error:'This file type is not allowed.'});const filename=basename(decodeURIComponent(req.get('x-file-name')||'upload')).replace(/[\x00-\x1f\\/:*?"<>|]/g,'_').slice(0,255)||'upload';const id=randomUUID();const key=`${id}${extname(filename).toLowerCase().slice(0,12)}`;const clientId=req.query.clientId?String(req.query.clientId):null;const projectId=req.query.projectId?String(req.query.projectId):null;const folderId=req.query.folderId?String(req.query.folderId):null;await mkdir(uploadsDir,{recursive:true});await writeFile(join(uploadsDir,key),req.body,{flag:'wx'});try{await pool.query('INSERT INTO files (id,folder_id,client_id,project_id,name,storage_key,mime_type,size_bytes,visibility,uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?)',[id,folderId,clientId,projectId,filename,key,mime,req.body.length,String(req.query.visibility)==='client'?'client':'internal',req.user.id]);}catch(error){await import('node:fs/promises').then(fs=>fs.rm(join(uploadsDir,key),{force:true}));throw error;}res.status(201).json({data:{id,name:filename,mimeType:mime,sizeBytes:req.body.length,visibility:String(req.query.visibility)==='client'?'client':'internal'}});}));
app.get('/api/files',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT id,folder_id,client_id,project_id,name,mime_type,size_bytes,visibility,uploaded_by,created_at FROM files ORDER BY created_at DESC');res.json({data:rows});}));
app.get('/api/files/:id/download',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT name,storage_key,mime_type FROM files WHERE id=?',[req.params.id]);if(!rows[0])return notFound(res,'File');const key=basename(rows[0].storage_key);res.setHeader('Content-Type',rows[0].mime_type);res.setHeader('Content-Disposition',`${req.query.inline==='1'?'inline':'attachment'}; filename*=UTF-8''${encodeURIComponent(rows[0].name)}`);createReadStream(join(uploadsDir,key)).on('error',()=>res.status(404).end()).pipe(res);}));
app.delete('/api/files/:id',asyncRoute(async(req,res)=>{const [rows]=await pool.query('SELECT storage_key FROM files WHERE id=?',[req.params.id]);if(!rows[0])return notFound(res,'File');await pool.query('DELETE FROM files WHERE id=?',[req.params.id]);await import('node:fs/promises').then(fs=>fs.rm(join(uploadsDir,basename(rows[0].storage_key)),{force:true}));res.status(204).end();}));

app.get('/api/team',asyncRoute(async(_req,res)=>{const [rows]=await pool.query('SELECT id,name,email,role,active,created_at FROM users ORDER BY name');res.json({data:rows});}));
app.post('/api/team',asyncRoute(async(req,res)=>{if(!['owner','admin'].includes(req.user.role))return res.status(403).json({error:'Admin access required.'});const d=validate(z.object({name:z.string().trim().min(2).max(160),email:z.email().max(254),password:z.string().min(12).max(128),role:z.enum(roles)}),req.body);if(!activeSmtpConfig)return res.status(503).json({error:'Configure SMTP in Settings before inviting team members so the welcome email can be sent.'});const email=d.email.trim().toLowerCase();const [existing]=await pool.query('SELECT id FROM users WHERE LOWER(email)=? LIMIT 1',[email]);if(existing.length)return res.status(409).json({error:'A team member already uses this email address.'});const id=randomUUID();await pool.query('INSERT INTO users (id,name,email,password_hash,role) VALUES (?,?,?,?,?)',[id,d.name,email,await bcrypt.hash(d.password,12),d.role]);let emailSent=true,emailError='';try{const config=activeSmtpConfig;const appUrl=process.env.APP_URL||req.get('origin')||`${req.protocol}://${req.get('host')}`;const roleName=({owner:'Owner',admin:'Administrator',manager:'Manager',designer:'Designer',production:'Production',finance:'Finance',viewer:'Viewer'})[d.role]||d.role;await createSmtpTransport(config).sendMail({from:`${config.fromName} <${config.fromEmail}>`,replyTo:config.replyTo||undefined,to:email,subject:'You have been added to the Plenus Design workspace',text:`Hello ${d.name},\n\nYour Plenus Design CRM workspace account is ready.\n\nSign in: ${appUrl}\nEmail: ${email}\nRole: ${roleName}\n\nPlease get your initial password directly from the person who invited you. It is not included in this email.\n\nPlenus Design`,html:`<div style="font-family:Arial,sans-serif;color:#172117;line-height:1.6;max-width:560px;margin:auto"><h2 style="color:#5e7d13">Welcome to Plenus Design</h2><p>Hello ${d.name.replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]))},</p><p>Your CRM workspace account is ready.</p><p><a href="${appUrl}">Sign in to Plenus Design CRM</a></p><p><b>Email:</b> ${email}<br/><b>Role:</b> ${roleName}</p><p>Please get your initial password directly from the person who invited you. It is not included in this email.</p><p>Plenus Design</p></div>`});}catch(error){emailSent=false;emailError=error instanceof Error?error.message:'Mail delivery failed.';}res.status(201).json({data:{id,name:d.name,email,role:d.role,active:true},emailSent,emailError});}));

app.use((err, _req, res, _next) => {
  if (err?.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'A record with that unique value already exists.' });
  if (err?.code === 'ER_NO_REFERENCED_ROW_2') return res.status(400).json({ error: 'A linked record does not exist.' });
  const status = Number(err.status) || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'The server could not complete this request.' : err.message });
});

if(process.env.NODE_ENV==='production'){
  const dist=fileURLToPath(new URL('../dist/',import.meta.url));
  app.use(express.static(dist,{index:'index.html',fallthrough:true}));
  app.get(/^(?!\/api(?:\/|$)).*/,(_req,res)=>res.sendFile(join(dist,'index.html')));
}
const host=process.env.API_HOST||'127.0.0.1';
app.listen(port,host,()=>console.log(`Plenus API listening at http://${host}:${port}`));
