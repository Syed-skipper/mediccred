import { verifyAccessToken } from '../security/jwt.js';
import { cleanString } from '../security/sanitize.js';
import { HttpError } from './security.js';

export function isAdminRole(role) {
  return role === 'ADMIN' || role === 'SUPER_ADMIN';
}

export function authenticateRequest(req, db, config) {
  const authHeader = String(req.headers.authorization || '');
  if (!authHeader.startsWith('Bearer ')) {
    throw new HttpError(401, 'Authentication required', 'UNAUTHORIZED');
  }
  const token = authHeader.slice(7).trim();
  const claims = verifyAccessToken(token, config.accessSecret);
  if (!claims) {
    throw new HttpError(401, 'Invalid or expired access token', 'INVALID_TOKEN');
  }

  const user = db
    .prepare(
      `SELECT id, email, display_name, role, status, token_version, created_at
       FROM users WHERE id = ?`,
    )
    .get(claims.sub);

  if (!user) {
    throw new HttpError(401, 'Account not found', 'UNAUTHORIZED');
  }
  if (user.status !== 'ACTIVE') {
    throw new HttpError(403, `Account is ${user.status.toLowerCase()}`, 'ACCOUNT_INACTIVE');
  }
  if (claims.tv !== user.token_version) {
    throw new HttpError(401, 'Session has been revoked', 'TOKEN_REVOKED');
  }

  // Enforce single-device binding for CLIENT accounts when enabled
  const settings = db.prepare(`SELECT single_device_enforcement FROM app_settings WHERE id = 1`).get();
  const deviceId = cleanString(req.headers['x-device-id'] || '', 128);
  if (user.role === 'CLIENT' && settings?.single_device_enforcement && deviceId) {
    const dev = db
      .prepare(`SELECT id, is_revoked, is_blocked FROM devices WHERE id = ? AND user_id = ?`)
      .get(deviceId, user.id);
    if (dev) {
      if (dev.is_blocked) {
        throw new HttpError(403, 'This device is blocked by an administrator', 'DEVICE_BLOCKED');
      }
      if (dev.is_revoked) {
        throw new HttpError(403, 'This device binding has been revoked', 'DEVICE_REVOKED');
      }
      db.prepare(`UPDATE devices SET last_active_at = ? WHERE id = ?`).run(new Date().toISOString(), dev.id);
    }
  }

  return {
    id: user.id,
    email: user.email,
    displayName: user.display_name,
    role: user.role,
    status: user.status,
    tokenVersion: user.token_version,
    createdAt: user.created_at,
  };
}

export function requireRole(user, allowedRoles) {
  if (!allowedRoles.includes(user.role)) {
    throw new HttpError(403, 'Insufficient permissions', 'FORBIDDEN');
  }
}
