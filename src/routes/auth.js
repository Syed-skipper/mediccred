import { writeAudit } from '../db/database.js';
import { authenticateRequest } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import {
  generateId,
  generateRandomToken,
  hashPassword,
  hashRefreshToken,
  verifyPassword,
} from '../security/crypto.js';
import { signAccessToken } from '../security/jwt.js';
import { cleanString, isValidEmail } from '../security/sanitize.js';

// Precomputed scrypt hash for constant-time rejection of unknown emails
let dummyHashPromise = null;
function getDummyHash() {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPassword('DummyPassword#2026!NeverUsed');
  }
  return dummyHashPromise;
}

function formatUser(u) {
  return {
    id: u.id,
    email: u.email,
    displayName: u.display_name,
    role: u.role,
    status: u.status,
  };
}

function issueTokens(db, user, deviceId, familyId, config) {
  const accessToken = signAccessToken(
    { sub: user.id, role: user.role, tv: user.token_version },
    config.accessSecret,
    config.accessTtlSeconds,
  );
  const rawRefresh = generateRandomToken(32);
  const tokenHash = hashRefreshToken(rawRefresh, config.refreshPepper);
  const expiresAt = new Date(Date.now() + config.refreshTtlSeconds * 1000).toISOString();

  db.prepare(
    `INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, device_id, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(generateId('rt'), user.id, familyId, tokenHash, deviceId || null, expiresAt);

  return { accessToken, refreshToken: rawRefresh, expiresIn: config.accessTtlSeconds };
}

export async function handleAuthRoutes(req, res, ctx) {
  const { method, pathname, db, config, ip, checkLimit, requestId } = ctx;

  if (method === 'POST' && pathname === '/api/v1/auth/login') {
    const rate = checkLimit(`login:${ip}`, 15);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      throw new HttpError(429, 'Too many login attempts. Try again shortly.', 'RATE_LIMITED');
    }

    const body = await readJsonBody(req, 16_384);
    const email = cleanString(body.email, 254).toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    const deviceId = cleanString(body.deviceId || req.headers['x-device-id'] || '', 128);
    const deviceLabel = cleanString(body.deviceLabel || 'Mobile Device', 120);
    const deviceModel = cleanString(body.deviceModel || '', 120) || null;
    const osVersion = cleanString(body.osVersion || '', 120) || null;

    if (!isValidEmail(email) || !password || password.length > 128) {
      throw new HttpError(400, 'Valid email and password are required.', 'INVALID_INPUT');
    }

    const user = db.prepare(`SELECT * FROM users WHERE email = ?`).get(email);
    if (!user) {
      await verifyPassword(password, await getDummyHash());
      throw new HttpError(401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      throw new HttpError(429, 'Account temporarily locked due to failed logins.', 'ACCOUNT_LOCKED');
    }

    const valid = await verifyPassword(password, user.password_hash);
    if (!valid) {
      const nextFails = Number(user.failed_login_count || 0) + 1;
      const shouldLock = nextFails >= config.loginMaxAttempts;
      const lockedUntil = shouldLock
        ? new Date(Date.now() + config.loginLockoutMinutes * 60_000).toISOString()
        : null;
      db.prepare(`UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?`).run(
        shouldLock ? 0 : nextFails,
        lockedUntil,
        new Date().toISOString(),
        user.id,
      );
      writeAudit(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: shouldLock ? 'Account locked (brute-force protection)' : 'Failed login attempt',
        ip,
      });
      throw new HttpError(401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    if (user.status !== 'ACTIVE') {
      throw new HttpError(403, `This account is ${user.status.toLowerCase()}.`, 'ACCOUNT_INACTIVE');
    }

    // Single-device binding enforcement for CLIENT accounts
    const settings = db.prepare(`SELECT single_device_enforcement FROM app_settings WHERE id = 1`).get();
    if (user.role === 'CLIENT' && settings?.single_device_enforcement && deviceId) {
      const existing = db.prepare(`SELECT * FROM devices WHERE user_id = ?`).all(user.id);
      const thisDev = existing.find((d) => d.id === deviceId);
      if (thisDev) {
        if (thisDev.is_blocked) {
          throw new HttpError(403, 'This device has been blocked by an administrator.', 'DEVICE_BLOCKED');
        }
        if (thisDev.is_revoked) {
          throw new HttpError(403, 'This device binding has been revoked.', 'DEVICE_REVOKED');
        }
        db.prepare(`UPDATE devices SET last_active_at = ?, device_label = ? WHERE id = ?`).run(
          new Date().toISOString(),
          deviceLabel,
          deviceId,
        );
      } else {
        const otherActive = existing.find((d) => !d.is_revoked);
        if (otherActive) {
          throw new HttpError(
            403,
            'This account is already bound to another device. Ask an administrator to reset your device.',
            'DEVICE_LIMIT_REACHED',
          );
        }
        db.prepare(
          `INSERT INTO devices (id, user_id, device_label, device_model, os_version, last_active_at, registered_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(deviceId, user.id, deviceLabel, deviceModel, osVersion, new Date().toISOString(), new Date().toISOString());
      }
    }

    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?`,
    ).run(nowIso, nowIso, user.id);

    const familyId = generateId('fam');
    const tokens = issueTokens(db, user, deviceId, familyId, config);

    writeAudit(db, { actorId: user.id, actorEmail: user.email, action: 'User signed in', target: deviceId || null, ip });
    sendJson(res, 200, { user: formatUser(user), ...tokens }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/refresh') {
    const rate = checkLimit(`refresh:${ip}`, 30);
    if (!rate.allowed) {
      throw new HttpError(429, 'Too many refresh requests', 'RATE_LIMITED');
    }

    const body = await readJsonBody(req, 16_384);
    const rawRefresh = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
    const deviceId = cleanString(body.deviceId || req.headers['x-device-id'] || '', 128);
    if (!rawRefresh) {
      throw new HttpError(400, 'refreshToken is required', 'INVALID_INPUT');
    }

    const tokenHash = hashRefreshToken(rawRefresh, config.refreshPepper);
    const record = db.prepare(`SELECT * FROM refresh_tokens WHERE token_hash = ?`).get(tokenHash);
    if (!record) {
      throw new HttpError(401, 'Invalid refresh token', 'INVALID_REFRESH_TOKEN');
    }

    // Reuse detection: if an already-rotated token is presented again, revoke entire family!
    if (record.revoked_at) {
      const nowIso = new Date().toISOString();
      db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`).run(
        nowIso,
        record.family_id,
      );
      db.prepare(`UPDATE users SET token_version = token_version + 1 WHERE id = ?`).run(record.user_id);
      writeAudit(db, {
        actorId: record.user_id,
        actorEmail: record.user_id,
        action: 'SECURITY: Refresh token reuse detected; session family revoked',
        ip,
      });
      throw new HttpError(401, 'Refresh token reuse detected. Please sign in again.', 'TOKEN_REUSE_DETECTED');
    }

    if (new Date(record.expires_at).getTime() <= Date.now()) {
      throw new HttpError(401, 'Refresh token expired', 'REFRESH_EXPIRED');
    }

    const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(record.user_id);
    if (!user || user.status !== 'ACTIVE') {
      throw new HttpError(403, 'Account is not active', 'ACCOUNT_INACTIVE');
    }

    const nowIso = new Date().toISOString();
    db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?`).run(nowIso, record.id);
    const tokens = issueTokens(db, user, deviceId || record.device_id, record.family_id, config);

    sendJson(res, 200, { user: formatUser(user), ...tokens }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/logout') {
    const authUser = authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 16_384).catch(() => ({}));
    const rawRefresh = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
    const nowIso = new Date().toISOString();

    if (rawRefresh) {
      const tokenHash = hashRefreshToken(rawRefresh, config.refreshPepper);
      const record = db.prepare(`SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND user_id = ?`).get(
        tokenHash,
        authUser.id,
      );
      if (record) {
        db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`).run(
          nowIso,
          record.family_id,
        );
      }
    } else {
      db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`).run(
        nowIso,
        authUser.id,
      );
    }

    db.prepare(`UPDATE users SET token_version = token_version + 1 WHERE id = ?`).run(authUser.id);
    writeAudit(db, { actorId: authUser.id, actorEmail: authUser.email, action: 'User signed out', ip });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/auth/me') {
    const authUser = authenticateRequest(req, db, config);
    const deviceId = cleanString(req.headers['x-device-id'] || '', 128);
    const dev = deviceId
      ? db.prepare(`SELECT * FROM devices WHERE id = ? AND user_id = ?`).get(deviceId, authUser.id)
      : null;

    sendJson(
      res,
      200,
      {
        user: {
          id: authUser.id,
          email: authUser.email,
          displayName: authUser.displayName,
          role: authUser.role,
          status: authUser.status,
        },
        device: dev
          ? {
              id: dev.id,
              userId: dev.user_id,
              deviceLabel: dev.device_label,
              deviceModel: dev.device_model,
              osVersion: dev.os_version,
              isRevoked: Boolean(dev.is_revoked),
              isBlocked: Boolean(dev.is_blocked),
              lastActiveAt: dev.last_active_at,
              registeredAt: dev.registered_at,
            }
          : null,
      },
      requestId,
    );
    return true;
  }

  if (method === 'PATCH' && pathname === '/api/v1/auth/profile') {
    const authUser = authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 8_192);
    const displayName = cleanString(body.displayName, 100);
    if (!displayName) {
      throw new HttpError(400, 'displayName is required', 'INVALID_INPUT');
    }
    db.prepare(`UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?`).run(
      displayName,
      new Date().toISOString(),
      authUser.id,
    );
    sendJson(
      res,
      200,
      {
        user: {
          id: authUser.id,
          email: authUser.email,
          displayName,
          role: authUser.role,
          status: authUser.status,
        },
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/delete-account') {
    const authUser = authenticateRequest(req, db, config);
    const nowIso = new Date().toISOString();
    db.prepare(
      `UPDATE users SET status = 'DISABLED', deletion_requested_at = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?`,
    ).run(nowIso, nowIso, authUser.id);
    db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`).run(
      nowIso,
      authUser.id,
    );
    writeAudit(db, {
      actorId: authUser.id,
      actorEmail: authUser.email,
      action: 'User requested account deletion',
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  return false;
}
