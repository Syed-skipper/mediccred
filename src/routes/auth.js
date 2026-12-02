import { writeAudit } from '../db/pool.js';
import { authenticateRequest } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import {
  decryptMfaSecret,
  encryptMfaSecret,
  generateId,
  generateRandomToken,
  generateTotpSecretBase32,
  hashPassword,
  hashRefreshToken,
  validatePasswordStrength,
  verifyPassword,
  verifyTotpCode,
} from '../security/crypto.js';
import { signAccessToken, verifyAccessToken } from '../security/jwt.js';
import { cleanString, isValidEmail } from '../security/sanitize.js';
import { issueSignedOfflineAuthorization } from '../security/signing.js';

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
    mustChangePassword: Boolean(u.must_change_password),
    mfaEnabled: Boolean(u.mfa_enabled),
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

async function checkAndBindClientDevice(db, user, body, req, settings) {
  const deviceId = cleanString(body.deviceId || req.headers['x-device-id'] || '', 128);
  const deviceLabel = cleanString(body.deviceLabel || 'Mobile Device', 120);
  const deviceModel = cleanString(body.deviceModel || '', 120) || null;
  const osVersion = cleanString(body.osVersion || '', 120) || null;
  const publicKeySpki = cleanString(body.publicKeySpkiBase64 || '', 512) || null;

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
      await db.query(
        `UPDATE devices SET last_active_at = NOW(), device_label = $1, public_key_spki = COALESCE($2, public_key_spki) WHERE id = $3`,
        [deviceLabel, publicKeySpki, deviceId],
      );
    } else {
      const otherActive = existing.find((d) => !d.is_revoked);
      if (otherActive) {
        throw new HttpError(
          403,
          'This account is already bound to another device. Ask an administrator to reset your device.',
          'DEVICE_LIMIT_REACHED',
          {
            deviceLabel: otherActive.device_label,
            deviceModel: otherActive.device_model,
            registeredAt:
              otherActive.registered_at instanceof Date
                ? otherActive.registered_at.toISOString()
                : otherActive.registered_at,
          },
        );
      }
      await db.query(
        `INSERT INTO devices (id, user_id, device_label, device_model, os_version, public_key_spki, last_active_at, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())`,
        [deviceId, user.id, deviceLabel, deviceModel, osVersion, publicKeySpki],
      );
    }
  }
  return deviceId;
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
    const mfaCode = cleanString(body.mfaCode || '', 12);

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

    if (user.mfa_enabled && user.mfa_secret_enc) {
      if (!mfaCode) {
        const mfaChallengeToken = signAccessToken(
          { sub: user.id, purpose: 'mfa_challenge', tv: user.token_version },
          config.accessSecret,
          300,
        );
        sendJson(res, 200, { mfaRequired: true, mfaChallengeToken }, requestId);
        return true;
      }
      const secret = decryptMfaSecret(user.mfa_secret_enc, config.accessSecret);
      if (!secret || !verifyTotpCode(secret, mfaCode)) {
        throw new HttpError(401, 'Invalid MFA verification code.', 'INVALID_MFA_CODE');
      }
    }

    const { rows: settingsRows } = await db.query(`SELECT * FROM app_settings WHERE id = 1`);
    const settings = settingsRows[0];

    const deviceId = await checkAndBindClientDevice(db, user, body, req, settings);

    await db.query(
      `UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [user.id],
    );

    const familyId = generateId('fam');
    const tokens = await issueTokens(db, user, deviceId, familyId, config);
    const offlineTtlDays = Number(settings?.offline_auth_ttl_days ?? 7);
    const offlineAuthorization = await issueSignedOfflineAuthorization(db, user, deviceId, offlineTtlDays);

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'User signed in',
      target: deviceId || null,
      ip,
    });
    sendJson(
      res,
      200,
      { mfaRequired: false, user: formatUser(user), ...tokens, offlineAuthorization },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/mfa/verify-login') {
    const rate = checkLimit(`mfa:${ip}`, 15);
    if (!rate.allowed) {
      throw new HttpError(429, 'Too many MFA verification attempts.', 'RATE_LIMITED');
    }
    const body = await readJsonBody(req, 16_384);
    const challengeToken = cleanString(body.mfaChallengeToken || '', 2048);
    const code = cleanString(body.code || '', 12);
    const claims = verifyAccessToken(challengeToken, config.accessSecret);
    if (!claims || claims.purpose !== 'mfa_challenge') {
      throw new HttpError(401, 'Invalid or expired MFA challenge.', 'INVALID_MFA_CHALLENGE');
    }

    const { rows: userRows } = await db.query(`SELECT * FROM users WHERE id = $1`, [claims.sub]);
    const user = userRows[0];
    if (!user || user.status !== 'ACTIVE' || claims.tv !== user.token_version) {
      throw new HttpError(401, 'Session unavailable.', 'UNAUTHORIZED');
    }
    const secret = decryptMfaSecret(user.mfa_secret_enc, config.accessSecret);
    if (!secret || !verifyTotpCode(secret, code)) {
      throw new HttpError(401, 'Invalid MFA verification code.', 'INVALID_MFA_CODE');
    }

    const { rows: settingsRows } = await db.query(`SELECT * FROM app_settings WHERE id = 1`);
    const settings = settingsRows[0];
    const deviceId = await checkAndBindClientDevice(db, user, body, req, settings);

    await db.query(
      `UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [user.id],
    );
    const familyId = generateId('fam');
    const tokens = await issueTokens(db, user, deviceId, familyId, config);
    const offlineTtlDays = Number(settings?.offline_auth_ttl_days ?? 7);
    const offlineAuthorization = await issueSignedOfflineAuthorization(db, user, deviceId, offlineTtlDays);

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'User signed in with MFA',
      target: deviceId || null,
      ip,
    });
    sendJson(
      res,
      200,
      { mfaRequired: false, user: formatUser(user), ...tokens, offlineAuthorization },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/mfa/setup') {
    const authUser = await authenticateRequest(req, db, config);
    const secretBase32 = generateTotpSecretBase32();
    const encrypted = encryptMfaSecret(secretBase32, config.accessSecret);
    await db.query(`UPDATE users SET mfa_secret_enc = $1, updated_at = NOW() WHERE id = $2`, [
      encrypted,
      authUser.id,
    ]);
    const issuer = encodeURIComponent('MedAccred');
    const account = encodeURIComponent(authUser.email);
    const otpauthUri = `otpauth://totp/${issuer}:${account}?secret=${secretBase32}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
    sendJson(res, 200, { secretBase32, otpauthUri }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/mfa/enable') {
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 4096);
    const code = cleanString(body.code || '', 12);
    const { rows } = await db.query(`SELECT mfa_secret_enc FROM users WHERE id = $1`, [authUser.id]);
    const enc = rows[0]?.mfa_secret_enc;
    if (!enc) {
      throw new HttpError(400, 'Run MFA setup first.', 'MFA_NOT_INITIALIZED');
    }
    const secret = decryptMfaSecret(enc, config.accessSecret);
    if (!secret || !verifyTotpCode(secret, code)) {
      throw new HttpError(400, 'Invalid 6-digit authenticator code.', 'INVALID_MFA_CODE');
    }
    await db.query(`UPDATE users SET mfa_enabled = TRUE, updated_at = NOW() WHERE id = $1`, [authUser.id]);
    await writeAudit(db, {
      actorId: authUser.id,
      actorEmail: authUser.email,
      action: 'Enabled TOTP MFA',
      ip,
    });
    sendJson(res, 200, { mfaEnabled: true }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/mfa/disable') {
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 4096);
    const password = typeof body.password === 'string' ? body.password : '';
    const { rows } = await db.query(`SELECT password_hash FROM users WHERE id = $1`, [authUser.id]);
    if (!rows[0] || !(await verifyPassword(password, rows[0].password_hash))) {
      throw new HttpError(401, 'Current password is invalid.', 'INVALID_CREDENTIALS');
    }
    await db.query(
      `UPDATE users SET mfa_enabled = FALSE, mfa_secret_enc = NULL, updated_at = NOW() WHERE id = $1`,
      [authUser.id],
    );
    await writeAudit(db, {
      actorId: authUser.id,
      actorEmail: authUser.email,
      action: 'Disabled TOTP MFA',
      ip,
    });
    sendJson(res, 200, { mfaEnabled: false }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/change-password') {
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 8192);
    const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

    const { rows } = await db.query(`SELECT * FROM users WHERE id = $1`, [authUser.id]);
    const user = rows[0];
    if (!user || !(await verifyPassword(currentPassword, user.password_hash))) {
      throw new HttpError(401, 'Current password is incorrect.', 'INVALID_CREDENTIALS');
    }
    const pwErr = validatePasswordStrength(newPassword);
    if (pwErr) {
      throw new HttpError(400, pwErr, 'WEAK_PASSWORD');
    }
    if (currentPassword === newPassword) {
      throw new HttpError(400, 'New password must be different from current password.', 'INVALID_INPUT');
    }

    const nextHash = await hashPassword(newPassword);
    await db.query(
      `UPDATE users SET password_hash = $1, must_change_password = FALSE, updated_at = NOW() WHERE id = $2`,
      [nextHash, user.id],
    );
    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Changed account password',
      ip,
    });
    sendJson(res, 200, { success: true, mustChangePassword: false }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/auth/device-replacement-request') {
    const rate = checkLimit(`devreplace:${ip}`, 10);
    if (!rate.allowed) {
      throw new HttpError(429, 'Too many requests.', 'RATE_LIMITED');
    }
    const body = await readJsonBody(req, 16_384);
    const email = cleanString(body.email, 254).toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    const newDeviceId = cleanString(body.deviceId || '', 128);
    const newPublicKeySpki = cleanString(body.publicKeySpkiBase64 || '', 512) || null;
    const deviceLabel = cleanString(body.deviceLabel || 'Replacement Device', 120);
    const deviceModel = cleanString(body.deviceModel || '', 120) || null;
    const osVersion = cleanString(body.osVersion || '', 120) || null;
    const reason = cleanString(body.reason || 'Requested device replacement', 300);

    if (!isValidEmail(email) || !password || !newDeviceId) {
      throw new HttpError(400, 'Email, password, and new deviceId are required.', 'INVALID_INPUT');
    }
    const { rows: userRows } = await db.query(`SELECT * FROM users WHERE email = $1`, [email]);
    const user = userRows[0];
    if (!user || !(await verifyPassword(password, user.password_hash))) {
      throw new HttpError(401, 'Invalid credentials.', 'INVALID_CREDENTIALS');
    }
    if (user.status !== 'ACTIVE') {
      throw new HttpError(403, `Account is ${user.status.toLowerCase()}.`, 'ACCOUNT_INACTIVE');
    }

    const reqId = generateId('drr');
    await db.query(
      `INSERT INTO device_replacement_requests
       (id, user_id, new_device_id, new_public_key_spki, device_label, device_model, os_version, reason, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING')`,
      [reqId, user.id, newDeviceId, newPublicKeySpki, deviceLabel, deviceModel, osVersion, reason],
    );
    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Submitted device replacement request',
      target: newDeviceId,
      detail: reason,
      ip,
    });
    sendJson(res, 201, { requestId: reqId, status: 'PENDING' }, requestId);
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
    const activeDeviceId = deviceId || record.device_id;
    const tokens = await issueTokens(db, user, activeDeviceId, record.family_id, config);
    const { rows: settingsRows } = await db.query(`SELECT offline_auth_ttl_days FROM app_settings WHERE id = 1`);
    const offlineTtlDays = Number(settingsRows[0]?.offline_auth_ttl_days ?? 7);
    const offlineAuthorization = await issueSignedOfflineAuthorization(db, user, activeDeviceId, offlineTtlDays);

    sendJson(res, 200, { user: formatUser(user), ...tokens, offlineAuthorization }, requestId);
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

    const { rows: fullRows } = await db.query(
      `SELECT must_change_password, mfa_enabled FROM users WHERE id = $1`,
      [authUser.id],
    );
    const { rows: settingsRows } = await db.query(`SELECT offline_auth_ttl_days FROM app_settings WHERE id = 1`);
    const offlineTtlDays = Number(settingsRows[0]?.offline_auth_ttl_days ?? 7);
    const offlineAuthorization = await issueSignedOfflineAuthorization(db, authUser, deviceId, offlineTtlDays);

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
          mustChangePassword: Boolean(fullRows[0]?.must_change_password),
          mfaEnabled: Boolean(fullRows[0]?.mfa_enabled),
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
        offlineAuthorization,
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

  if (method === 'POST' && pathname === '/api/v1/auth/device-register') {
    const authUser = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 16_384);
    const { rows: settingsRows } = await db.query(`SELECT * FROM app_settings WHERE id = 1`);
    const settings = settingsRows[0];
    const deviceId = await checkAndBindClientDevice(db, authUser, body, req, settings);
    if (!deviceId) {
      throw new HttpError(400, 'deviceId is required', 'INVALID_INPUT');
    }
    const offlineTtlDays = Number(settings?.offline_auth_ttl_days ?? 7);
    const offlineAuthorization = await issueSignedOfflineAuthorization(db, authUser, deviceId, offlineTtlDays);
    await writeAudit(db, {
      actorId: authUser.id,
      actorEmail: authUser.email,
      action: 'Registered device',
      target: deviceId,
      ip,
    });
    sendJson(res, 200, { success: true, deviceId, offlineAuthorization }, requestId);
    return true;
  }

  return false;
}
