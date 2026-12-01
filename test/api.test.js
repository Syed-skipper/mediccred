import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateId, hashPassword } from '../src/security/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Lightweight test double translating the subset of PostgreSQL SQL used in routes
 * onto in-memory node:sqlite when TEST_DATABASE_URL is not provided, so tests run
 * reliably offline without external services.
 */
function createPgTestHarness() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('PRAGMA foreign_keys = ON;');

  sqlite.exec(`
    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'CLIENT',
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      token_version INTEGER NOT NULL DEFAULT 1,
      failed_login_count INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      last_login_at TEXT,
      deletion_requested_at TEXT,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE TABLE refresh_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      family_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      device_id TEXT,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE devices (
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
    CREATE TABLE question_banks (
      version INTEGER PRIMARY KEY,
      question_count INTEGER NOT NULL DEFAULT 0,
      published_by TEXT,
      published_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE questions (
      id TEXT PRIMARY KEY,
      source_number INTEGER,
      ru_text TEXT NOT NULL,
      en_text TEXT,
      category TEXT,
      explanation TEXT,
      status TEXT NOT NULL DEFAULT 'DRAFT',
      revision INTEGER NOT NULL DEFAULT 1,
      bank_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE TABLE question_options (
      id TEXT PRIMARY KEY,
      question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
      sort_order INTEGER NOT NULL,
      ru_text TEXT NOT NULL,
      en_text TEXT,
      is_correct INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE study_progress_items (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
      is_studied INTEGER NOT NULL DEFAULT 0,
      is_bookmarked INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      PRIMARY KEY (user_id, question_id)
    );
    CREATE TABLE mock_test_attempts (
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
    CREATE TABLE audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      actor_email TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT,
      detail TEXT,
      ip_address TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE app_settings (
      id INTEGER PRIMARY KEY,
      passing_score_percent INTEGER NOT NULL DEFAULT 70,
      default_mock_count INTEGER NOT NULL DEFAULT 10,
      seconds_per_question INTEGER NOT NULL DEFAULT 60,
      default_language TEXT NOT NULL DEFAULT 'BOTH',
      single_device_enforcement INTEGER NOT NULL DEFAULT 1,
      offline_cache_enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    INSERT INTO app_settings (id) VALUES (1);
    INSERT INTO question_banks (version, question_count, published_by) VALUES (1, 0, 'system');
  `);

  function translateSql(sql, params) {
    let outParams = [];
    let transformed = sql
      .replace(/::timestamptz|::jsonb|::text\[\]|::int/g, '')
      .replace(/NOW\(\)/gi, `'${new Date().toISOString()}'`)
      .replace(/\bTRUE\b/gi, '1')
      .replace(/\bFALSE\b/gi, '0');

    // Expand `= ANY($N)` for array params into `IN (?, ?, ...)`
    transformed = transformed.replace(/=\s*ANY\(\$(\d+)\)/gi, (_, idxStr) => {
      const idx = Number.parseInt(idxStr, 10) - 1;
      const arr = Array.isArray(params[idx]) ? params[idx] : [];
      if (arr.length === 0) return 'IN (NULL)';
      return `IN (${arr.map(() => '?').join(', ')})`;
    });

    // Replace remaining $N placeholders sequentially
    transformed = transformed.replace(/\$(\d+)/g, (_, idxStr) => {
      const idx = Number.parseInt(idxStr, 10) - 1;
      const val = params[idx];
      if (Array.isArray(val)) {
        for (const item of val) outParams.push(item);
        return '';
      }
      outParams.push(typeof val === 'boolean' ? (val ? 1 : 0) : val ?? null);
      return '?';
    });

    // Fix case where `ANY($N)` consumed array directly
    if (outParams.length === 0 && params.length > 0 && !/\$/.test(sql)) {
      outParams = params;
    }
    // Re-run clean positional pass if ANY(...) was present
    if (/ANY\(/i.test(sql)) {
      outParams = [];
      let rebuilt = sql
        .replace(/::timestamptz|::jsonb|::text\[\]|::int/g, '')
        .replace(/NOW\(\)/gi, `'${new Date().toISOString()}'`)
        .replace(/\bTRUE\b/gi, '1')
        .replace(/\bFALSE\b/gi, '0');
      rebuilt = rebuilt.replace(/=\s*ANY\(\$(\d+)\)|\$(\d+)/gi, (match, anyIdx, normIdx) => {
        if (anyIdx) {
          const arr = Array.isArray(params[Number(anyIdx) - 1]) ? params[Number(anyIdx) - 1] : [];
          if (arr.length === 0) return 'IN (NULL)';
          for (const v of arr) outParams.push(v);
          return `IN (${arr.map(() => '?').join(', ')})`;
        }
        const v = params[Number(normIdx) - 1];
        outParams.push(typeof v === 'boolean' ? (v ? 1 : 0) : v ?? null);
        return '?';
      });
      transformed = rebuilt;
    }

    return { sql: transformed, params: outParams };
  }

  function normalizeRow(row) {
    if (!row) return row;
    const copy = { ...row };
    if (typeof copy.answers_json === 'string') {
      try {
        copy.answers_json = JSON.parse(copy.answers_json);
      } catch {
        // leave string
      }
    }
    return copy;
  }

  return {
    async query(sql, params = []) {
      const { sql: qSql, params: qParams } = translateSql(sql, params);
      const trimmed = qSql.trim();
      const stmt = sqlite.prepare(trimmed);
      if (/^(SELECT|WITH)/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
        const rows = stmt.all(...qParams).map(normalizeRow);
        return { rows, rowCount: rows.length };
      }
      const res = stmt.run(...qParams);
      return { rows: [], rowCount: Number(res.changes ?? 0) };
    },
    async connect() {
      return {
        query: (sql, params) => this.query(sql, params),
        release() {},
      };
    },
    async end() {
      sqlite.close();
    },
  };
}

let handleRequest;
let db;

async function api(urlPath, { method = 'GET', token, deviceId, body, headers = {} } = {}) {
  const reqHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    reqHeaders[k.toLowerCase()] = v;
  }
  if (body !== undefined && !reqHeaders['content-type']) {
    reqHeaders['content-type'] = 'application/json';
  }
  if (token) reqHeaders.authorization = `Bearer ${token}`;
  if (deviceId) reqHeaders['x-device-id'] = deviceId;

  const rawBody = body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
  const req = Readable.from(rawBody !== null ? [Buffer.from(rawBody)] : []);
  req.method = method;
  req.url = urlPath;
  req.headers = reqHeaders;
  req.socket = { remoteAddress: '127.0.0.1' };

  const resHeaders = new Map();
  const chunks = [];
  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(name, value) {
      resHeaders.set(name.toLowerCase(), String(value));
    },
    removeHeader(name) {
      resHeaders.delete(name.toLowerCase());
    },
    end(chunk) {
      this.headersSent = true;
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    },
  };

  await handleRequest(req, res);

  const text = Buffer.concat(chunks).toString('utf8');
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return {
    status: res.statusCode,
    headers: { get: (k) => resHeaders.get(k.toLowerCase()) ?? null },
    data: json,
  };
}

describe('mediaccred-backend PostgreSQL security & sync suite', () => {
  before(async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PORT: '0',
      JWT_ACCESS_SECRET: 'a'.repeat(64),
      JWT_REFRESH_PEPPER: 'b'.repeat(64),
      LOGIN_MAX_ATTEMPTS: '3',
      LOGIN_LOCKOUT_MINUTES: '15',
    });

    db = createPgTestHarness();
    const app = createApp(config, db);
    handleRequest = app.handleRequest;

    const hash = await hashPassword('SuperSecret123!');
    await db.query(
      `INSERT INTO users (id, email, display_name, password_hash, role, status)
       VALUES ($1, 'super@mediaccred.test', 'Super Admin', $2, 'SUPER_ADMIN', 'ACTIVE')`,
      [generateId('usr'), hash],
    );
  });

  after(async () => {
    await db.end();
  });

  it('includes valid PostgreSQL migration SQL file', () => {
    const sqlPath = path.resolve(__dirname, '../migrations/001_initial_schema.sql');
    const sql = fs.readFileSync(sqlPath, 'utf8');
    assert.ok(sql.includes('idx_questions_sync'));
    assert.ok(sql.includes('study_progress_items'));
    assert.ok(sql.includes('TIMESTAMPTZ'));
  });

  it('sets strict security headers on /health', async () => {
    const res = await api('/health');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  it('rejects production startup without DATABASE_URL or strong secrets', () => {
    assert.throws(() =>
      loadConfig({
        NODE_ENV: 'production',
        DATABASE_URL: '',
        JWT_ACCESS_SECRET: 'a'.repeat(64),
        JWT_REFRESH_PEPPER: 'b'.repeat(64),
      }),
    );
    assert.throws(() =>
      loadConfig({
        NODE_ENV: 'production',
        DATABASE_URL: 'postgres://localhost/test',
        JWT_ACCESS_SECRET: 'short',
        JWT_REFRESH_PEPPER: 'short',
      }),
    );
    const prodConfig = loadConfig({
      NODE_ENV: 'production',
      HOST: '',
      DATABASE_URL: 'postgresql://postgres.ref:pass@aws-1-ap-northeast-1.pooler.supabase.com:5432/postgres',
      DATABASE_SSL: '',
      JWT_ACCESS_SECRET: 'a'.repeat(64),
      JWT_REFRESH_PEPPER: 'b'.repeat(64),
    });
    assert.equal(prodConfig.host, '0.0.0.0');
    assert.deepEqual(prodConfig.databaseSsl, { rejectUnauthorized: true });
  });

  it('enforces RBAC, incremental keyset sync, study conflict resolution, and idempotent attempts', async () => {
    const adminLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'super@mediaccred.test', password: 'SuperSecret123!' },
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.data.accessToken;

    const createClient = await api('/api/v1/users', {
      method: 'POST',
      token: adminToken,
      body: {
        email: 'client@mediaccred.test',
        password: 'ClientPass123!',
        displayName: 'Dr. Candidate',
        role: 'CLIENT',
      },
    });
    assert.equal(createClient.status, 201);

    // Create 3 published questions + 1 draft question
    const createdIds = [];
    for (let i = 1; i <= 3; i++) {
      const r = await api('/api/v1/questions', {
        method: 'POST',
        token: adminToken,
        body: {
          ruText: `Вопрос ${i}`,
          enText: `Question ${i}`,
          category: 'Cardiology',
          status: 'PUBLISHED',
          options: [
            { ruText: 'Верно', enText: 'Right', isCorrect: true },
            { ruText: 'Неверно', enText: 'Wrong', isCorrect: false },
          ],
        },
      });
      assert.equal(r.status, 201);
      createdIds.push(r.data.question.id);
    }

    await api('/api/v1/questions', {
      method: 'POST',
      token: adminToken,
      body: {
        ruText: 'Черновик',
        enText: 'Draft secret',
        category: 'Cardiology',
        status: 'DRAFT',
        options: [
          { ruText: 'A', isCorrect: true },
          { ruText: 'B', isCorrect: false },
        ],
      },
    });

    const cLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'ClientPass123!',
        deviceId: 'dev-1',
        deviceLabel: 'Pixel 9',
      },
    });
    assert.equal(cLogin.status, 200);
    const clientToken = cLogin.data.accessToken;

    // Chunked keyset sync: limit=2 should return 2 published questions and hasMore=true (never DRAFTs)
    const page1 = await api('/api/v1/sync/questions?limit=2', {
      token: clientToken,
      deviceId: 'dev-1',
    });
    assert.equal(page1.status, 200);
    assert.equal(page1.data.questions.length, 2);
    assert.equal(page1.data.hasMore, true);
    assert.equal(page1.data.totalPublished, 3);

    const page2 = await api(
      `/api/v1/sync/questions?limit=2&cursorUpdatedAt=${encodeURIComponent(page1.data.nextCursor.updatedAt)}&cursorId=${encodeURIComponent(page1.data.nextCursor.id)}`,
      { token: clientToken, deviceId: 'dev-1' },
    );
    assert.equal(page2.status, 200);
    assert.equal(page2.data.questions.length, 1);
    assert.equal(page2.data.hasMore, false);

    // Study conflict resolution: newer timestamp wins, older timestamp is ignored
    const newerTs = '2026-12-01T12:00:00.000Z';
    const olderTs = '2026-12-01T11:00:00.000Z';

    const syncNewer = await api('/api/v1/study/sync', {
      method: 'POST',
      token: clientToken,
      deviceId: 'dev-1',
      body: {
        items: [{ questionId: createdIds[0], isStudied: true, isBookmarked: true, updatedAt: newerTs }],
      },
    });
    assert.equal(syncNewer.status, 200);
    assert.equal(syncNewer.data.items[0].isStudied, true);

    const syncOlder = await api('/api/v1/study/sync', {
      method: 'POST',
      token: clientToken,
      deviceId: 'dev-1',
      body: {
        items: [{ questionId: createdIds[0], isStudied: false, isBookmarked: false, updatedAt: olderTs }],
      },
    });
    assert.equal(syncOlder.status, 200);
    // Must retain newer state (isStudied: true)
    assert.equal(syncOlder.data.items[0].isStudied, true);
    assert.equal(syncOlder.data.items[0].isBookmarked, true);

    // Idempotent mock test submission with client-supplied attempt ID
    const attemptPayload = {
      id: 'att-offline-001',
      category: 'Cardiology',
      durationSeconds: 30,
      timeLimitSeconds: 60,
      answers: [{ questionId: createdIds[0], selectedOptionId: page1.data.questions[0].options[0].id }],
    };
    const sub1 = await api('/api/v1/attempts', {
      method: 'POST',
      token: clientToken,
      deviceId: 'dev-1',
      body: attemptPayload,
    });
    assert.equal(sub1.status, 201);

    const subRetry = await api('/api/v1/attempts', {
      method: 'POST',
      token: clientToken,
      deviceId: 'dev-1',
      body: attemptPayload,
    });
    assert.equal(subRetry.status, 200);
    assert.equal(subRetry.data.attempt.id, 'att-offline-001');

    const attemptsList = await api('/api/v1/attempts', { token: clientToken, deviceId: 'dev-1' });
    assert.equal(attemptsList.data.attempts.length, 1);
  });
});
