import pg from 'pg';
import { generateId } from '../security/crypto.js';

const { Pool } = pg;

export function createPool(config) {
  return new Pool({
    connectionString: config.databaseUrl,
    ssl: config.databaseSsl || undefined,
    max: 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
}

export async function withTransaction(pool, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export async function writeAudit(db, { actorId = null, actorEmail, action, target = null, detail = null, ip = null }) {
  await db.query(
    `INSERT INTO audit_logs (id, actor_id, actor_email, action, target, detail, ip_address, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())`,
    [generateId('aud'), actorId, actorEmail, action, target, detail, ip],
  );
}
