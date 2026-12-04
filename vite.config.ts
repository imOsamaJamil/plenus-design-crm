import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

function stripeInvoiceCheckout() {
  let stripeSecret = '';
  let apiEnabled = false;
  return {
    name: 'plenus-stripe-invoice-checkout',
    configResolved(config: { mode: string; root: string }) {
      const env = loadEnv(config.mode, config.root, '');
      stripeSecret = process.env.STRIPE_SECRET_KEY || env.STRIPE_SECRET_KEY || '';
      apiEnabled = env.VITE_API_ENABLED === 'true';
    },
    configureServer(server: { middlewares: { use: (handler: (req: any, res: any, next: (error?: unknown) => void) => void) => void } }) {
      server.middlewares.use((req, res, next) => {
        if (apiEnabled) return next();
        const path = req.url?.split('?')[0];
        if (!['/api/stripe/status', '/api/stripe/configure', '/api/stripe/test'].includes(path || '')) return next();
        const remote = req.socket.remoteAddress || '';
        if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(remote)) {
          res.statusCode = 403;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'Stripe configuration is restricted to the local prototype.' }));
          return;
        }
        const json = (status: number, body: unknown) => {
          res.statusCode = status;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(body));
        };
        if (path === '/api/stripe/status' && req.method === 'GET') {
          void fetch('http://127.0.0.1:3001/api/settings/stripe', { headers: { cookie: String(req.headers.cookie || '') } }).then(async response => { if (response.status === 401 || response.status === 403) { json(response.status, await response.json()); return; } if (response.ok) { json(200, await response.json()); return; } json(200, { configured: Boolean(stripeSecret), mode: stripeSecret.startsWith('sk_live_') ? 'Live' : 'Test' }); }).catch(() => json(200, { configured: Boolean(stripeSecret), mode: stripeSecret.startsWith('sk_live_') ? 'Live' : 'Test' }));
          return;
        }
        if ((path === '/api/stripe/configure' || path === '/api/stripe/test') && req.method !== 'POST') {
          res.statusCode = 405;
          res.setHeader('Allow', 'POST');
          res.end();
          return;
        }
        void (async () => {
          try {
            const chunks: Buffer[] = [];
            for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            const input = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { secretKey?: string; mode?: string; currency?: string };
            if (path === '/api/stripe/configure') {
              const key = String(input.secretKey || '').trim();
              const mode = String(input.mode || 'Test').toLowerCase();
              if (!/^sk_(test|live)_/.test(key)) {
                json(400, { error: 'Enter a valid Stripe secret key.' });
                return;
              }
              if ((mode === 'test' && !key.startsWith('sk_test_')) || (mode === 'live' && !key.startsWith('sk_live_'))) {
                json(400, { error: `The secret key does not match ${mode} mode.` });
                return;
              }
              stripeSecret = key;
            }
            if (!stripeSecret) {
              json(503, { error: 'Stripe is not configured. Enter a secret key first.' });
              return;
            }
            const stripeResponse = await fetch('https://api.stripe.com/v1/account', {
              headers: { Authorization: `Basic ${Buffer.from(`${stripeSecret}:`).toString('base64')}`, 'Stripe-Version': '2026-02-25.clover' },
            });
            const account = await stripeResponse.json() as { id?: string; livemode?: boolean; business_profile?: { name?: string }; error?: { message?: string } };
            if (!stripeResponse.ok) {
              json(400, { error: account.error?.message || 'Stripe could not verify this key.' });
              return;
            }
            const apiResponse = await fetch(path === '/api/stripe/configure' ? 'http://127.0.0.1:3001/api/settings/stripe' : 'http://127.0.0.1:3001/api/settings/stripe/test', { method: path === '/api/stripe/configure' ? 'PUT' : 'POST', headers: { 'Content-Type': 'application/json', cookie: String(req.headers.cookie || '') }, body: JSON.stringify({ secretKey: stripeSecret, mode: account.livemode ? 'Live' : 'Test', currency: input.currency || 'USD' }) });
            if (apiResponse.status === 401 || apiResponse.status === 403) { json(apiResponse.status, await apiResponse.json()); return; }
            if (!apiResponse.ok) { const error = await apiResponse.json().catch(() => ({})); json(apiResponse.status, error); return; }
            json(200, { configured: true, mode: account.livemode ? 'Live' : 'Test', accountId: account.id, accountName: account.business_profile?.name || 'Stripe account' });
          } catch (error) {
            json(400, { error: error instanceof Error ? error.message : 'Stripe connection failed.' });
          }
        })();
      });
      server.middlewares.use((req, res, next) => {
        if (apiEnabled) return next();
        if (req.url?.split('?')[0] !== '/api/stripe/payment-links') return next();
        if (req.method !== 'POST') {
          res.statusCode = 405;
          res.setHeader('Allow', 'POST');
          res.end();
          return;
        }
        const remote = req.socket.remoteAddress || '';
        if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(remote)) {
          res.statusCode = 403;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'This prototype payment endpoint only accepts local requests.' }));
          return;
        }
        void (async () => {
          try {
            const chunks: Buffer[] = [];
            let size = 0;
            for await (const chunk of req) {
              const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
              size += buffer.length;
              if (size > 100_000) throw new Error('Invoice data is too large.');
              chunks.push(buffer);
            }
            const input = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
              invoiceId?: string; title?: string; email?: string; currency?: string; mode?: string;
              items?: { description?: string; quantity?: number; unitPrice?: number; discountAmount?: number; discountPercent?: number }[];
            };
            if (!stripeSecret) {
              res.statusCode = 503;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Stripe is not connected. Set STRIPE_SECRET_KEY in the server environment first.' }));
              return;
            }
            const invoiceId = String(input.invoiceId || '').trim();
            const currency = String(input.currency || 'USD').toLowerCase();
            const mode = String(input.mode || 'Test').toLowerCase();
            const items = Array.isArray(input.items) ? input.items : [];
            if (!/^INV-[A-Za-z0-9-]+$/.test(invoiceId) || !/^[a-z]{3}$/.test(currency) || items.length < 1 || items.length > 100) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Invoice details are invalid.' }));
              return;
            }
            const isTestKey = stripeSecret.startsWith('sk_test_');
            if ((mode === 'test' && !isTestKey) || (mode === 'live' && isTestKey)) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: `The server Stripe key does not match ${mode} mode.` }));
              return;
            }
            const host = String(req.headers.host || '');
            if (!/^(localhost|127\.0\.0\.1):\d+$/.test(host)) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Could not create a local payment return address.' }));
              return;
            }
            const baseUrl = `http://${host}`;
            const form = new URLSearchParams();
            form.set('mode', 'payment');
            form.set('client_reference_id', invoiceId);
            form.set('metadata[invoice_id]', invoiceId);
            form.set('success_url', `${baseUrl}/?payment=success&invoice=${encodeURIComponent(invoiceId)}`);
            form.set('cancel_url', `${baseUrl}/?payment=cancelled&invoice=${encodeURIComponent(invoiceId)}`);
            if (input.email) form.set('customer_email', input.email);
            items.forEach((item, index) => {
              const quantity = Math.floor(Number(item.quantity) || 0);
              const unitPrice = Number(item.unitPrice) || 0;
              const discountAmount = Number(item.discountAmount) || unitPrice * (Number(item.discountPercent) || 0) / 100;
              if (discountAmount < 0 || discountAmount > unitPrice) throw new Error('Each item discount must be between $0 and its unit price.');
              const unitAmount = Math.round((unitPrice - discountAmount) * 100);
              const description = String(item.description || input.title || 'Invoice item').slice(0, 200);
              if (quantity < 1 || unitAmount < 0) throw new Error('Invoice quantities and prices must be valid.');
              form.set(`line_items[${index}][price_data][currency]`, currency);
              form.set(`line_items[${index}][price_data][unit_amount]`, String(unitAmount));
              form.set(`line_items[${index}][price_data][product_data][name]`, description);
              form.set(`line_items[${index}][quantity]`, String(quantity));
            });
            const stripeResponse = await fetch('https://api.stripe.com/v1/checkout/sessions', {
              method: 'POST',
              headers: {
                Authorization: `Basic ${Buffer.from(`${stripeSecret}:`).toString('base64')}`,
                'Content-Type': 'application/x-www-form-urlencoded',
                'Stripe-Version': '2026-02-25.clover',
              },
              body: form,
            });
            const result = await stripeResponse.json() as { id?: string; url?: string; error?: { message?: string } };
            if (!stripeResponse.ok || !result.url) {
              res.statusCode = stripeResponse.status >= 400 && stripeResponse.status < 500 ? 400 : 502;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: result.error?.message || 'Stripe could not create a Checkout link.' }));
              return;
            }
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ id: result.id, url: result.url }));
          } catch (error) {
            res.statusCode = 400;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: error instanceof Error ? error.message : 'Payment link creation failed.' }));
          }
        })();
      });
    },
  };
}

export default defineConfig({ plugins: [react(), stripeInvoiceCheckout()], server: { proxy: { '/api': { target: 'http://127.0.0.1:3001', changeOrigin: false } } } });
