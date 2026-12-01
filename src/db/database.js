import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { generateId } from '../security/crypto.js';

export function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 5000;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'CLIENT' CHECK (role IN ('SUPER_ADMIN', 'ADMIN', 'CLIENT')),
      status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED', 'PENDING')),
      token_version INTEGER NOT NULL DEFAULT 1,
      failed_login_count INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      last_login_at TEXT,
      deletion_requested_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      family_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      device_id TEXT,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
    CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);

    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device_label TEXT NOT NULL,
      device_model TEXT,
      os_version TEXT,
      is_revoked INTEGER NOT NULL DEFAULT 0,
      is_blocked INTEGER NOT NULL DEFAULT 0,
      last_active_at TEXT,
      registered_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

    CREATE TABLE IF NOT EXISTS question_banks (
      version INTEGER PRIMARY KEY,
      question_count INTEGER NOT NULL DEFAULT 0,
      published_by TEXT,
      published_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS questions (
      id TEXT PRIMARY KEY,
      source_number INTEGER,
      ru_text TEXT NOT NULL,
      en_text TEXT,
      category TEXT,
      explanation TEXT,
      status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PUBLISHED', 'ARCHIVED')),
      revision INTEGER NOT NULL DEFAULT 1,
      bank_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS question_options (
      id TEXT PRIMARY KEY,
      question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
      sort_order INTEGER NOT NULL,
      ru_text TEXT NOT NULL,
      en_text TEXT,
      is_correct INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_options_question ON question_options(question_id);

    CREATE TABLE IF NOT EXISTS study_progress (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      studied_ids TEXT NOT NULL DEFAULT '[]',
      bookmarked_ids TEXT NOT NULL DEFAULT '[]',
      last_studied_at TEXT
    );

    CREATE TABLE IF NOT EXISTS mock_test_attempts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      category TEXT NOT NULL DEFAULT 'ALL',
      total_questions INTEGER NOT NULL,
      correct_count INTEGER NOT NULL,
      score_percent INTEGER NOT NULL,
      passed INTEGER NOT NULL,
      duration_seconds INTEGER NOT NULL,
      time_limit_seconds INTEGER NOT NULL,
      answers_json TEXT NOT NULL,
      completed_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_attempts_user ON mock_test_attempts(user_id);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      actor_email TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT,
      detail TEXT,
      ip_address TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      passing_score_percent INTEGER NOT NULL DEFAULT 70,
      default_mock_count INTEGER NOT NULL DEFAULT 10,
      seconds_per_question INTEGER NOT NULL DEFAULT 60,
      default_language TEXT NOT NULL DEFAULT 'BOTH' CHECK (default_language IN ('BOTH', 'RU', 'EN')),
      single_device_enforcement INTEGER NOT NULL DEFAULT 1,
      offline_cache_enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  // Initialize singleton settings & initial bank v1
  db.prepare(`INSERT OR IGNORE INTO app_settings (id) VALUES (1)`).run();
  const bankRow = db.prepare(`SELECT COUNT(*) AS cnt FROM question_banks`).get();
  if (Number(bankRow.cnt) === 0) {
    db.prepare(
      `INSERT INTO question_banks (version, question_count, published_by) VALUES (1, 0, 'system')`,
    ).run();
  }

  return db;
}

export function writeAudit(db, { actorId = null, actorEmail, action, target = null, detail = null, ip = null }) {
  db.prepare(
    `INSERT INTO audit_logs (id, actor_id, actor_email, action, target, detail, ip_address, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(generateId('aud'), actorId, actorEmail, action, target, detail, ip, new Date().toISOString());
}
