import crypto from 'node:crypto';

function parsePositiveInt(raw, fallback) {
  const n = Number.parseInt(String(raw ?? ''), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function loadConfig(overrides = {}) {
  const env = { ...process.env, ...overrides };
  const nodeEnv = env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  const databaseUrl = String(env.DATABASE_URL || '').trim();
  if (!databaseUrl && nodeEnv !== 'test') {
    throw new Error('FATAL: DATABASE_URL is required (e.g. postgres://user:pass@127.0.0.1:5432/mediaccred).');
  }

  let accessSecret = env.JWT_ACCESS_SECRET || '';
  let refreshPepper = env.JWT_REFRESH_PEPPER || '';

  const isWeak = (s) => !s || s.length < 32 || s.includes('CHANGE_ME');

  if (isProd && (isWeak(accessSecret) || isWeak(refreshPepper) || accessSecret === refreshPepper)) {
    throw new Error(
      'FATAL: In production, JWT_ACCESS_SECRET and JWT_REFRESH_PEPPER must be distinct secrets of at least 32 characters.',
    );
  }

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

  const sslEnv = String(env.DATABASE_SSL ?? '').trim().toLowerCase();
  const isSslUrl = /sslmode=require|\.supabase\.(co|com)\b/i.test(databaseUrl);
  const useSsl = sslEnv ? sslEnv === 'true' : isSslUrl;
  const rejectUnauthorized = String(env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? 'true').toLowerCase() !== 'false';

  const rawHost = String(env.HOST || '').trim();
  const isLoopback = rawHost === '127.0.0.1' || rawHost === 'localhost' || rawHost === '::1';
  const host = rawHost && !(env.RENDER && isLoopback) ? rawHost : isProd || env.RENDER ? '0.0.0.0' : '127.0.0.1';

  return {
    nodeEnv,
    isProd,
    host,
    port: parsePositiveInt(env.PORT, 8443),
    databaseUrl,
    databaseSsl: useSsl ? { rejectUnauthorized } : false,
    accessSecret,
    refreshPepper,
    accessTtlSeconds: parsePositiveInt(env.ACCESS_TTL_SECONDS, 900),
    refreshTtlSeconds: parsePositiveInt(env.REFRESH_TTL_SECONDS, 60 * 60 * 24 * 7),
    corsOrigins,
    trustProxy: String(env.TRUST_PROXY || '').toLowerCase() === 'true',
    rateLimitWindowMs: parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, 60_000),
    rateLimitMaxRequests: parsePositiveInt(env.RATE_LIMIT_MAX_REQUESTS, 240),
    loginMaxAttempts: parsePositiveInt(env.LOGIN_MAX_ATTEMPTS, 5),
    loginLockoutMinutes: parsePositiveInt(env.LOGIN_LOCKOUT_MINUTES, 15),
  };
}
