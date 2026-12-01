import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { runMigrations } from '../src/db/migrator.js';
import { createPool } from '../src/db/pool.js';

const envPath = path.resolve('.env');
if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
  process.loadEnvFile(envPath);
}

const config = loadConfig();
const pool = createPool(config);

try {
  const applied = await runMigrations(pool);
  if (applied.length === 0) {
    console.log('Database migrations are already up to date.');
  } else {
    console.log('Applied migrations:', applied.join(', '));
  }
} finally {
  await pool.end();
}
