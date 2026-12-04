import 'dotenv/config';
import { readFile } from 'node:fs/promises';
import { pool } from './db.js';

try {
  const schema = await readFile(new URL('../database/schema.sql', import.meta.url), 'utf8');
  for (const statement of schema.split(';').map((item) => item.trim()).filter(Boolean)) {
    await pool.query(statement);
  }
  const [depositColumn] = await pool.query("SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='invoices' AND column_name='deposit_amount'");
  if (!depositColumn.length) await pool.query('ALTER TABLE invoices ADD COLUMN deposit_amount DECIMAL(13,2) NOT NULL DEFAULT 0 AFTER total');
  console.log('Database schema is up to date.');
} catch (error) {
  console.error('Database migration failed:', error.message);
  process.exitCode = 1;
} finally {
  await pool.end();
}
