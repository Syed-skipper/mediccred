import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { runMigrations } from '../src/db/migrator.js';
import { createPool, writeAudit } from '../src/db/pool.js';
import { generateId, hashPassword, validatePasswordStrength } from '../src/security/crypto.js';
import { cleanString, isValidEmail } from '../src/security/sanitize.js';

const envPath = path.resolve('.env');
if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile(envPath);
}

function getArg(name) {
  const idx = process.argv.indexOf(`--${name}`);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : '';
}

const email = cleanString(getArg('email') || process.env.ADMIN_EMAIL || '', 254).toLowerCase();
const password = getArg('password') || process.env.ADMIN_PASSWORD || '';
const displayName = cleanString(getArg('name') || process.env.ADMIN_NAME || 'Super Admin', 100);

if (!isValidEmail(email)) {
  console.error('Usage: npm run create-admin -- --email admin@example.com --password "StrongPassword123" --name "Super Admin"');
  process.exit(1);
}

const pwErr = validatePasswordStrength(password);
if (pwErr) {
  console.error(`Password error: ${pwErr}`);
  process.exit(1);
}

const config = loadConfig();
const pool = createPool(config);

try {
  await runMigrations(pool);
  const { rows } = await pool.query(`SELECT id FROM users WHERE email = $1`, [email]);
  if (rows.length > 0) {
    console.error(`Account already exists for ${email}`);
    process.exit(1);
  }

  const id = generateId('usr');
  const pwHash = await hashPassword(password);

  await pool.query(
    `INSERT INTO users (id, email, display_name, password_hash, role, status)
     VALUES ($1, $2, $3, $4, 'SUPER_ADMIN', 'ACTIVE')`,
    [id, email, displayName, pwHash],
  );

  await writeAudit(pool, {
    actorId: id,
    actorEmail: email,
    action: 'Bootstrapped SUPER_ADMIN account via CLI',
  });

  console.log(`Created SUPER_ADMIN account for ${email} (id: ${id})`);
} finally {
  await pool.end();
}
