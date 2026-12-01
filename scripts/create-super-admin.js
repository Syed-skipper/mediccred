import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { openDatabase, writeAudit } from '../src/db/database.js';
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
const db = openDatabase(config.dbPath);

try {
  const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email);
  if (existing) {
    console.error(`Account already exists for ${email}`);
    process.exit(1);
  }

  const id = generateId('usr');
  const pwHash = await hashPassword(password);
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO users (id, email, display_name, password_hash, role, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, 'SUPER_ADMIN', 'ACTIVE', ?, ?)`,
  ).run(id, email, displayName, pwHash, nowIso, nowIso);

  writeAudit(db, {
    actorId: id,
    actorEmail: email,
    action: 'Bootstrapped SUPER_ADMIN account via CLI',
  });

  console.log(`Created SUPER_ADMIN account for ${email} (id: ${id})`);
} finally {
  db.close();
}
