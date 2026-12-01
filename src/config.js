import crypto from 'node:crypto';
import path from 'node:path';

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(String(raw ?? ''), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function loadConfig(overrides = {}) {
  const env = { ...process.env, ...overrides };
  const nodeEnv = env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  let accessSecret = env.JWT_ACCESS_SECRET || '';
  let refreshPepper = env.JWT_REFRESH_PEPPER || '';

  const isWeak = (s) => !s || s.length < 32 || s.includes('CHANGE_ME');

  if (isProd && (isWeak(accessSecret) || isWeak(refreshPepper) || accessSecret === refreshPepper)) {
    throw new Error(
      'FATAL: In production, JWT_ACCESS_SECRET and JWT_REFRESH_PEPPER must be distinct secrets of at least 32 characters.',
    );
  }

  // In development/test without .env secrets, generate ephemeral per-process CSPRNG secrets
  // so no static/guessable fallback key is ever shipped in source code.
  if (isWeak(accessSecret)) {
    accessSecret = crypto.randomBytes(48).toString('hex');
  }
  if (isWeak(refreshPepper)) {
    refreshPepper = crypto.randomBytes(48).toString('hex');
  }

  const corsOrigins = String(env.CORS_ORIGINS || '')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  return {
    nodeEnv,
    isProd,
    host: env.HOST || '127.0.0.1',
    port: parsePositiveInt(env.PORT, 8443),
    accessSecret,
    refreshPepper,
    accessTtlSeconds: parsePositiveInt(env.ACCESS_TTL_SECONDS, 900), // 15 minutes
    refreshTtlSeconds: parsePositiveInt(env.REFRESH_TTL_SECONDS, 60 * 60 * 24 * 7), // 7 days
    corsOrigins,
    trustProxy: String(env.TRUST_PROXY || '').toLowerCase() === 'true',
    dbPath:
      env.DB_PATH === ':memory:'
        ? ':memory:'
        : env.DB_PATH
        ? path.resolve(env.DB_PATH)
        : path.resolve('./data/mediaccred.sqlite'),
    rateLimitWindowMs: parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, 60_000),
    rateLimitMaxRequests: parsePositiveInt(env.RATE_LIMIT_MAX_REQUESTS, 120),
    loginMaxAttempts: parsePositiveInt(env.LOGIN_MAX_ATTEMPTS, 5),
    loginLockoutMinutes: parsePositiveInt(env.LOGIN_LOCKOUT_MINUTES, 15),
  };
}
