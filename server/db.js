import mysql from 'mysql2/promise';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const publicKeyPath = process.env.DB_PUBLIC_KEY_FILE;
let serverPublicKey;
if (publicKeyPath) {
  try { serverPublicKey = readFileSync(resolve(publicKeyPath)); }
  catch { throw new Error(`Could not read the MySQL server public key file: ${publicKeyPath}`); }
}

export const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'plenus',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'plenus_crm',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  timezone: 'Z',
  decimalNumbers: true,
  charset: 'utf8mb4',
  ...(serverPublicKey ? { serverPublicKey } : {}),
  ...(process.env.DB_SSL === 'true' ? { ssl: { ca: process.env.DB_CA_FILE ? readFileSync(resolve(process.env.DB_CA_FILE)) : undefined, rejectUnauthorized: true } } : {}),
});

export async function transaction(work) {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const result = await work(connection);
    await connection.commit();
    return result;
  } catch (error) {
    await connection.rollback();
    throw error;
  } finally {
    connection.release();
  }
}
