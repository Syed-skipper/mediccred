import { writeAudit } from '../db/pool.js';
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

async function issueTokens(db, user, deviceId, familyId, config) {
  const accessToken = signAccessToken(
    { sub: user.id, role: user.role, tv: user.token_version },
    config.accessSecret,
    config.accessTtlSeconds,
  );
  const rawRefresh = generateRandomToken(32);
  const tokenHash = hashRefreshToken(rawRefresh, config.refreshPepper);
  const expiresAt = new Date(Date.now() + config.refreshTtlSeconds * 1000).toISOString();

  await db.query(
    `INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, device_id, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [generateId('rt'), user.id, familyId, tokenHash, deviceId || null, expiresAt],
  );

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

    const { rows: userRows } = await db.query(`SELECT * FROM users WHERE email = $1`, [email]);
    const user = userRows[0];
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
      await db.query(
        `UPDATE users SET failed_login_count = $1, locked_until = $2, updated_at = NOW() WHERE id = $3`,
        [shouldLock ? 0 : nextFails, lockedUntil, user.id],
      );
      await writeAudit(db, {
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

    const { rows: settingsRows } = await db.query(`SELECT single_device_enforcement FROM app_settings WHERE id = 1`);
    const settings = settingsRows[0];

    if (user.role === 'CLIENT' && settings?.single_device_enforcement && deviceId) {
      const { rows: existing } = await db.query(`SELECT * FROM devices WHERE user_id = $1`, [user.id]);
      const thisDev = existing.find((d) => d.id === deviceId);
      if (thisDev) {
        if (thisDev.is_blocked) {
          throw new HttpError(403, 'This device has been blocked by an administrator.', 'DEVICE_BLOCKED');
        }
        if (thisDev.is_revoked) {
          throw new HttpError(403, 'This device binding has been revoked.', 'DEVICE_REVOKED');
        }
        await db.query(`UPDATE devices SET last_active_at = NOW(), device_label = $1 WHERE id = $2`, [
          deviceLabel,
          deviceId,
        ]);
      } else {
        const otherActive = existing.find((d) => !d.is_revoked);
        if (otherActive) {
          throw new HttpError(
            403,
            'This account is already bound to another device. Ask an administrator to reset your device.',
            'DEVICE_LIMIT_REACHED',
          );
        }
        await db.query(
          `INSERT INTO devices (id, user_id, device_label, device_model, os_version, last_active_at, registered_at)
           VALUES ($1, $2, $3, $4, $5, NOW(), NOW())`,
          [deviceId, user.id, deviceLabel, deviceModel, osVersion],
        );
      }
    }

    await db.query(
      `UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [user.id],
    );

    const familyId = generateId('fam');
    const tokens = await issueTokens(db, user, deviceId, familyId, config);

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'User signed in',
      target: deviceId || null,
      ip,
    });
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
    const { rows: rtRows } = await db.query(`SELECT * FROM refresh_tokens WHERE token_hash = $1`, [tokenHash]);
    const record = rtRows[0];
    if (!record) {
      throw new HttpError(401, 'Invalid refresh token', 'INVALID_REFRESH_TOKEN');
    }

    if (record.revoked_at) {
      await db.query(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1 AND revoked_at IS NULL`,
        [record.family_id],
      );
      await db.query(`UPDATE users SET token_version = token_version + 1 WHERE id = $1`, [record.user_id]);
      await writeAudit(db, {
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

    const { rows: userRows } = await db.query(`SELECT * FROM users WHERE id = $1`, [record.user_id]);
    const user = userRows[0];
    if (!user || user.status !== 'ACTIVE') {
      throw new HttpError(403, 'Account is not active', 'ACCOUNT_INACTIVE');
    }

    await db.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1`, [record.id]);
    const tokens = await issueTokens(db, user, deviceId || record.device_id, record.family_id, config);

    sendJson(res, 200, { user: formatUser(user), ...tokens }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/logout') {
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 16_384).catch(() => ({}));
    const rawRefresh = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';

    if (rawRefresh) {
      const tokenHash = hashRefreshToken(rawRefresh, config.refreshPepper);
      const { rows } = await db.query(
        `SELECT family_id FROM refresh_tokens WHERE token_hash = $1 AND user_id = $2`,
        [tokenHash, authUser.id],
      );
      if (rows[0]) {
        await db.query(
          `UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1 AND revoked_at IS NULL`,
          [rows[0].family_id],
        );
      }
    } else {
      await db.query(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
        [authUser.id],
      );
    }

    await db.query(`UPDATE users SET token_version = token_version + 1 WHERE id = $1`, [authUser.id]);
    await writeAudit(db, { actorId: authUser.id, actorEmail: authUser.email, action: 'User signed out', ip });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/auth/me') {
    const authUser = await authenticateRequest(req, db, config);
    const deviceId = cleanString(req.headers['x-device-id'] || '', 128);
    let dev = null;
    if (deviceId) {
      const { rows } = await db.query(`SELECT * FROM devices WHERE id = $1 AND user_id = $2`, [
        deviceId,
        authUser.id,
      ]);
      dev = rows[0] || null;
    }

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
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 8_192);
    const displayName = cleanString(body.displayName, 100);
    if (!displayName) {
      throw new HttpError(400, 'displayName is required', 'INVALID_INPUT');
    }
    await db.query(`UPDATE users SET display_name = $1, updated_at = NOW() WHERE id = $2`, [
      displayName,
      authUser.id,
    ]);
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
    const authUser = await authenticateRequest(req, db, config);
    await db.query(
      `UPDATE users SET status = 'DISABLED', deletion_requested_at = NOW(), token_version = token_version + 1, updated_at = NOW() WHERE id = $1`,
      [authUser.id],
    );
    await db.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
      authUser.id,
    ]);
    await writeAudit(db, {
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
