import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateId, hashPassword } from '../src/security/crypto.js';

let handleRequest;
let db;

async function api(path, { method = 'GET', token, deviceId, body, headers = {} } = {}) {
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
  req.url = path;
  req.headers = reqHeaders;
  req.socket = { remoteAddress: '127.0.0.1' };

  const resHeaders = new Map();
  let chunks = [];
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

describe('mediaccred-backend security & API suite', () => {
  before(async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PORT: '0',
      DB_PATH: ':memory:',
      JWT_ACCESS_SECRET: 'a'.repeat(64),
      JWT_REFRESH_PEPPER: 'b'.repeat(64),
      LOGIN_MAX_ATTEMPTS: '3',
      LOGIN_LOCKOUT_MINUTES: '15',
    });

    const app = createApp(config);
    handleRequest = app.handleRequest;
    db = app.db;

    // Seed SUPER_ADMIN directly in test DB
    const hash = await hashPassword('SuperSecret123!');
    db.prepare(
      `INSERT INTO users (id, email, display_name, password_hash, role, status)
       VALUES (?, 'super@mediaccred.test', 'Super Admin', ?, 'SUPER_ADMIN', 'ACTIVE')`,
    ).run(generateId('usr'), hash);
  });

  after(() => {
    db.close();
  });

  it('sets strict security headers on /health', async () => {
    const res = await api('/health');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  it('rejects production startup with weak or identical secrets', () => {
    assert.throws(() =>
      loadConfig({
        NODE_ENV: 'production',
        JWT_ACCESS_SECRET: 'short',
        JWT_REFRESH_PEPPER: 'short',
      }),
    );
  });

  it('rejects non-JSON content-type and tampered JWTs', async () => {
    const res1 = await api('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: '{"email":"a@b.com","password":"x"}',
    });
    assert.equal(res1.status, 415);

    const res2 = await api('/api/v1/auth/me', {
      token: 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhIn0.',
    });
    assert.equal(res2.status, 401);
  });

  it('enforces RBAC, rotating refresh tokens with reuse detection, device binding, and mock test grading', async () => {
    // 1. Login as SUPER_ADMIN
    const adminLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'super@mediaccred.test', password: 'SuperSecret123!' },
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.data.accessToken;

    // 2. Create CLIENT & ADMIN users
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

    const createAdmin = await api('/api/v1/users', {
      method: 'POST',
      token: adminToken,
      body: {
        email: 'admin@mediaccred.test',
        password: 'AdminPass123!',
        displayName: 'Regular Admin',
        role: 'ADMIN',
      },
    });
    assert.equal(createAdmin.status, 201);

    // 3. Create & publish a question
    const createQ = await api('/api/v1/questions', {
      method: 'POST',
      token: adminToken,
      body: {
        ruText: 'Тестовый вопрос',
        enText: 'Test question',
        category: 'Cardiology',
        status: 'PUBLISHED',
        options: [
          { ruText: 'Верно', enText: 'Right', isCorrect: true },
          { ruText: 'Неверно', enText: 'Wrong', isCorrect: false },
        ],
      },
    });
    assert.equal(createQ.status, 201);
    const q = createQ.data.question;

    // 4. Client logs in on device-A
    const cLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'ClientPass123!',
        deviceId: 'device-A',
        deviceLabel: 'Pixel 9',
      },
    });
    assert.equal(cLogin.status, 200);
    const clientToken = cLogin.data.accessToken;
    const refresh1 = cLogin.data.refreshToken;

    // 5. Client cannot access admin endpoints
    const forbidden = await api('/api/v1/users', { token: clientToken, deviceId: 'device-A' });
    assert.equal(forbidden.status, 403);

    // 6. Client cannot log in from a second device while bound to device-A
    const secondDev = await api('/api/v1/auth/login', {
      method: 'POST',
      body: {
        email: 'client@mediaccred.test',
        password: 'ClientPass123!',
        deviceId: 'device-B',
      },
    });
    assert.equal(secondDev.status, 403);
    assert.equal(secondDev.data.code, 'DEVICE_LIMIT_REACHED');

    // 7. Client submits mock test and gets server-verified score
    const submitAttempt = await api('/api/v1/attempts', {
      method: 'POST',
      token: clientToken,
      deviceId: 'device-A',
      body: {
        category: 'Cardiology',
        durationSeconds: 25,
        timeLimitSeconds: 60,
        answers: [{ questionId: q.id, selectedOptionId: q.options[0].id }],
      },
    });
    assert.equal(submitAttempt.status, 201);
    assert.equal(submitAttempt.data.attempt.scorePercent, 100);
    assert.equal(submitAttempt.data.attempt.passed, true);

    // 8. Refresh token rotation + reuse detection
    const rotated = await api('/api/v1/auth/refresh', {
      method: 'POST',
      body: { refreshToken: refresh1, deviceId: 'device-A' },
    });
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.data.refreshToken, refresh1);

    // Replaying old refresh1 must trigger TOKEN_REUSE_DETECTED and revoke the family
    const replay = await api('/api/v1/auth/refresh', {
      method: 'POST',
      body: { refreshToken: refresh1, deviceId: 'device-A' },
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.data.code, 'TOKEN_REUSE_DETECTED');

    // Even rotated token is now revoked because family was compromised
    const afterRevoke = await api('/api/v1/auth/refresh', {
      method: 'POST',
      body: { refreshToken: rotated.data.refreshToken, deviceId: 'device-A' },
    });
    assert.equal(afterRevoke.status, 401);

    // 9. Regular ADMIN cannot create a SUPER_ADMIN
    const regAdminLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'admin@mediaccred.test', password: 'AdminPass123!' },
    });
    const escalate = await api('/api/v1/users', {
      method: 'POST',
      token: regAdminLogin.data.accessToken,
      body: {
        email: 'hacker@mediaccred.test',
        password: 'HackerPass123!',
        role: 'SUPER_ADMIN',
      },
    });
    assert.equal(escalate.status, 403);
  });

  it('locks account after configured failed login attempts', async () => {
    const hash = await hashPassword('ValidLockPass123!');
    db.prepare(
      `INSERT INTO users (id, email, display_name, password_hash, role, status)
       VALUES (?, 'locktest@mediaccred.test', 'Lock User', ?, 'CLIENT', 'ACTIVE')`,
    ).run(generateId('usr'), hash);

    for (let i = 0; i < 3; i++) {
      const r = await api('/api/v1/auth/login', {
        method: 'POST',
        body: { email: 'locktest@mediaccred.test', password: 'WrongPassword123!' },
      });
      assert.equal(r.status, 401);
    }

    const locked = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'locktest@mediaccred.test', password: 'ValidLockPass123!' },
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.data.code, 'ACCOUNT_LOCKED');
  });
});
