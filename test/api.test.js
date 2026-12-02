import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import {
  computeTotpCode,
  generateId,
  hashPassword,
  sha256Hex,
  verifyPayloadEcdsa,
} from '../src/security/crypto.js';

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
      must_change_password INTEGER NOT NULL DEFAULT 0,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      mfa_secret_enc TEXT,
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
      public_key_spki TEXT,
      is_revoked INTEGER NOT NULL DEFAULT 0,
      is_blocked INTEGER NOT NULL DEFAULT 0,
      last_active_at TEXT,
      registered_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE device_replacement_requests (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      new_device_id TEXT NOT NULL,
      new_public_key_spki TEXT,
      device_label TEXT NOT NULL,
      device_model TEXT,
      os_version TEXT,
      reason TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'PENDING',
      reviewed_by TEXT,
      reviewed_at TEXT,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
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
    CREATE TABLE question_revisions (
      id TEXT PRIMARY KEY,
      question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
      revision INTEGER NOT NULL,
      snapshot_json TEXT NOT NULL,
      changed_by TEXT,
      change_summary TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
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
      offline_auth_ttl_days INTEGER NOT NULL DEFAULT 7,
      study_set_size INTEGER NOT NULL DEFAULT 100,
      require_mfa_for_admins INTEGER NOT NULL DEFAULT 0,
      signing_private_key_pem TEXT,
      signing_public_key_spki TEXT,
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
      .replace(/\bFALSE\b/gi, '0')
      .replace(/COALESCE\(ROUND\(AVG\(([^)]+)\)\),\s*0\)/gi, 'COALESCE(CAST(ROUND(AVG($1)) AS INTEGER), 0)');

    // Handle PostgreSQL ON CONFLICT (id) DO UPDATE SET ... EXCLUDED.col
    transformed = transformed.replace(/ON CONFLICT\s*\(([^)]+)\)\s*DO UPDATE SET/gi, 'ON CONFLICT ($1) DO UPDATE SET');
    transformed = transformed.replace(/\bEXCLUDED\./gi, 'excluded.');

    // Expand `= ANY($N)` and replace `$N` placeholders in a single pass
    transformed = transformed.replace(/=\s*ANY\(\$(\d+)\)|\$(\d+)/gi, (match, anyIdx, normIdx) => {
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

  it('includes valid PostgreSQL migration SQL files (001 & 002)', () => {
    const sql1 = fs.readFileSync(path.resolve(__dirname, '../migrations/001_initial_schema.sql'), 'utf8');
    const sql2 = fs.readFileSync(path.resolve(__dirname, '../migrations/002_extended_security_and_features.sql'), 'utf8');
    assert.ok(sql1.includes('idx_questions_sync'));
    assert.ok(sql1.includes('study_progress_items'));
    assert.ok(sql2.includes('device_replacement_requests'));
    assert.ok(sql2.includes('question_revisions'));
    assert.ok(sql2.includes('offline_auth_ttl_days'));
  });

  it('sets strict security headers on /health', async () => {
    const res = await api('/health');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cache-control'), 'no-store');

    const rootRes = await api('/');
    assert.equal(rootRes.status, 200);
    assert.equal(rootRes.data?.status, 'ok');

    const headRes = await api('/health', { method: 'HEAD' });
    assert.equal(headRes.status, 200);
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

    const renderLoopbackConfig = loadConfig({
      NODE_ENV: 'development',
      RENDER: 'true',
      HOST: '127.0.0.1',
      DATABASE_URL: 'postgres://localhost/test',
    });
    assert.equal(renderLoopbackConfig.host, '0.0.0.0');
  });

  it('enforces RBAC, signed sync packages, study LWW conflict resolution, and idempotent attempts', async () => {
    const adminLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'super@mediaccred.test', password: 'SuperSecret123!' },
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.data.accessToken;

    // Verify signed offline authorization payload from login
    const offlineAuth = adminLogin.data.offlineAuthorization;
    assert.ok(offlineAuth?.payloadJson);
    assert.equal(
      verifyPayloadEcdsa(
        offlineAuth.payloadJson,
        offlineAuth.signatureBase64,
        offlineAuth.signingPublicKeySpkiBase64,
      ),
      true,
    );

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
    assert.equal(createClient.data.user.mustChangePassword, true);
    const clientId = createClient.data.user.id;

    // Create regular ADMIN by SUPER_ADMIN, verify ADMIN cannot create another ADMIN
    const createAdmin = await api('/api/v1/users', {
      method: 'POST',
      token: adminToken,
      body: {
        email: 'admin2@mediaccred.test',
        password: 'AdminPass123!',
        displayName: 'Content Admin',
        role: 'ADMIN',
        mustChangePassword: false,
      },
    });
    assert.equal(createAdmin.status, 201);

    const admin2Login = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'admin2@mediaccred.test', password: 'AdminPass123!' },
    });
    assert.equal(admin2Login.status, 200);
    const forbiddenCreateAdmin = await api('/api/v1/users', {
      method: 'POST',
      token: admin2Login.data.accessToken,
      body: {
        email: 'escalate@mediaccred.test',
        password: 'EscalatePass123!',
        displayName: 'Escalated',
        role: 'ADMIN',
      },
    });
    assert.equal(forbiddenCreateAdmin.status, 403);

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

    // Update, check revision history, soft-delete and restore question 3
    const updQ = await api(`/api/v1/questions/${createdIds[2]}`, {
      method: 'PUT',
      token: adminToken,
      body: {
        ruText: 'Вопрос 3 (обновлён)',
        enText: 'Question 3 (updated)',
        category: 'Cardiology',
        status: 'PUBLISHED',
        changeSummary: 'Clarified prompt',
        options: [
          { ruText: 'Верно', enText: 'Right', isCorrect: true },
          { ruText: 'Неверно', enText: 'Wrong', isCorrect: false },
        ],
      },
    });
    assert.equal(updQ.status, 200);
    assert.equal(updQ.data.question.revision, 2);

    const revs = await api(`/api/v1/questions/${createdIds[2]}/revisions`, { token: adminToken });
    assert.equal(revs.status, 200);
    assert.equal(revs.data.revisions.length, 2);

    const delQ = await api(`/api/v1/questions/${createdIds[2]}`, { method: 'DELETE', token: adminToken });
    assert.equal(delQ.status, 200);
    const restoreQ = await api(`/api/v1/questions/${createdIds[2]}/restore`, {
      method: 'POST',
      token: adminToken,
      body: { status: 'PUBLISHED' },
    });
    assert.equal(restoreQ.status, 200);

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

    // Client login on dev-1
    const cLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'ClientPass123!',
        deviceId: 'dev-1',
        deviceLabel: 'Pixel 9',
        deviceModel: 'Pixel 9',
        osVersion: '15',
      },
    });
    assert.equal(cLogin.status, 200);
    const clientToken = cLogin.data.accessToken;
    assert.equal(cLogin.data.user.mustChangePassword, true);

    // First-login password change
    const chPw = await api('/api/v1/auth/change-password', {
      method: 'POST',
      token: clientToken,
      deviceId: 'dev-1',
      body: { currentPassword: 'ClientPass123!', newPassword: 'NewClientPass456!' },
    });
    assert.equal(chPw.status, 200);
    assert.equal(chPw.data.mustChangePassword, false);

    // Single-device conflict on dev-2 + replacement approval flow
    const conflictLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'NewClientPass456!',
        deviceId: 'dev-2',
        deviceLabel: 'Galaxy S25',
      },
    });
    assert.equal(conflictLogin.status, 403);
    assert.equal(conflictLogin.data.code, 'DEVICE_LIMIT_REACHED');
    assert.equal(conflictLogin.data.details.deviceLabel, 'Pixel 9');

    const replReq = await api('/api/v1/auth/device-replacement-request', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'NewClientPass456!',
        deviceId: 'dev-2',
        deviceLabel: 'Galaxy S25',
        reason: 'Upgraded phone',
      },
    });
    assert.equal(replReq.status, 201);

    const replList = await api('/api/v1/device-replacements', { token: adminToken });
    assert.equal(replList.status, 200);
    assert.equal(replList.data.requests.length, 1);

    const approveRepl = await api(`/api/v1/device-replacements/${replReq.data.requestId}/approve`, {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(approveRepl.status, 200);

    // Now dev-2 can log in, and dev-1 is revoked
    const dev2Login = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'NewClientPass456!',
        deviceId: 'dev-2',
        deviceLabel: 'Galaxy S25',
      },
    });
    assert.equal(dev2Login.status, 200);
    const dev2Token = dev2Login.data.accessToken;

    // Chunked keyset sync + ECDSA package signature verification
    const page1 = await api('/api/v1/sync/questions?limit=2', {
      token: dev2Token,
      deviceId: 'dev-2',
    });
    assert.equal(page1.status, 200);
    assert.equal(page1.data.questions.length, 2);
    assert.equal(page1.data.hasMore, true);
    assert.equal(page1.data.totalPublished, 3);
    assert.equal(sha256Hex(JSON.stringify(page1.data.questions)), page1.data.packageDigestSha256);
    assert.equal(
      verifyPayloadEcdsa(
        page1.data.packageDigestSha256,
        page1.data.signatureBase64,
        page1.data.signingPublicKeySpkiBase64,
      ),
      true,
    );

    const page2 = await api(
      `/api/v1/sync/questions?limit=2&cursorUpdatedAt=${encodeURIComponent(page1.data.nextCursor.updatedAt)}&cursorId=${encodeURIComponent(page1.data.nextCursor.id)}`,
      { token: dev2Token, deviceId: 'dev-2' },
    );
    assert.equal(page2.status, 200);
    assert.equal(page2.data.questions.length, 1);
    assert.equal(page2.data.hasMore, false);

    // Study conflict resolution: newer timestamp wins, older timestamp is ignored
    const newerTs = '2026-12-01T12:00:00.000Z';
    const olderTs = '2026-12-01T11:00:00.000Z';

    const syncNewer = await api('/api/v1/study/sync', {
      method: 'POST',
      token: dev2Token,
      deviceId: 'dev-2',
      body: {
        items: [{ questionId: createdIds[0], isStudied: true, isBookmarked: true, updatedAt: newerTs }],
      },
    });
    assert.equal(syncNewer.status, 200);
    assert.equal(syncNewer.data.items[0].isStudied, true);

    const syncOlder = await api('/api/v1/study/sync', {
      method: 'POST',
      token: dev2Token,
      deviceId: 'dev-2',
      body: {
        items: [{ questionId: createdIds[0], isStudied: false, isBookmarked: false, updatedAt: olderTs }],
      },
    });
    assert.equal(syncOlder.status, 200);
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
      token: dev2Token,
      deviceId: 'dev-2',
      body: attemptPayload,
    });
    assert.equal(sub1.status, 201);

    const subRetry = await api('/api/v1/attempts', {
      method: 'POST',
      token: dev2Token,
      deviceId: 'dev-2',
      body: attemptPayload,
    });
    assert.equal(subRetry.status, 200);
    assert.equal(subRetry.data.attempt.id, 'att-offline-001');

    const attemptsList = await api('/api/v1/attempts', { token: dev2Token, deviceId: 'dev-2' });
    assert.equal(attemptsList.data.attempts.length, 1);

    // Admin stats & password reset
    const statsRes = await api('/api/v1/admin/stats', { token: adminToken });
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.data.stats.questionsPublished, 3);
    assert.equal(statsRes.data.stats.totalAttempts, 1);

    const resetRes = await api(`/api/v1/users/${clientId}/reset-password`, {
      method: 'POST',
      token: adminToken,
      body: { temporaryPassword: 'TempReset999!' },
    });
    assert.equal(resetRes.status, 200);
  });

  it('supports TOTP MFA setup, login challenge, verification, and disable', async () => {
    const login = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'super@mediaccred.test', password: 'SuperSecret123!' },
    });
    const token = login.data.accessToken;

    const setup = await api('/api/v1/auth/mfa/setup', { method: 'POST', token });
    assert.equal(setup.status, 200);
    assert.ok(setup.data.secretBase32);
    assert.ok(setup.data.otpauthUri.startsWith('otpauth://totp/MedAccred:'));

    const code = computeTotpCode(setup.data.secretBase32, Math.floor(Date.now() / 1000 / 30));
    const enable = await api('/api/v1/auth/mfa/enable', {
      method: 'POST',
      token,
      body: { code },
    });
    assert.equal(enable.status, 200);
    assert.equal(enable.data.mfaEnabled, true);

    // Login without code returns MFA challenge
    const mfaChallenge = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'super@mediaccred.test', password: 'SuperSecret123!' },
    });
    assert.equal(mfaChallenge.status, 200);
    assert.equal(mfaChallenge.data.mfaRequired, true);
    assert.ok(mfaChallenge.data.mfaChallengeToken);

    const verify = await api('/api/v1/auth/mfa/verify-login', {
      method: 'POST',
      body: { mfaChallengeToken: mfaChallenge.data.mfaChallengeToken, code },
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.data.mfaRequired, false);
    assert.ok(verify.data.accessToken);

    const disable = await api('/api/v1/auth/mfa/disable', {
      method: 'POST',
      token: verify.data.accessToken,
      body: { password: 'SuperSecret123!' },
    });
    assert.equal(disable.status, 200);
    assert.equal(disable.data.mfaEnabled, false);
  });
});
