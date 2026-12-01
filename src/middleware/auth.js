import { verifyAccessToken } from '../security/jwt.js';
import { cleanString } from '../security/sanitize.js';
import { HttpError } from './security.js';

export function isAdminRole(role) {
  return role === 'ADMIN' || role === 'SUPER_ADMIN';
}

export async function authenticateRequest(req, db, config) {
  const authHeader = String(req.headers.authorization || '');
  if (!authHeader.startsWith('Bearer ')) {
    throw new HttpError(401, 'Authentication required', 'UNAUTHORIZED');
  }
  const token = authHeader.slice(7).trim();
  const claims = verifyAccessToken(token, config.accessSecret);
  if (!claims) {
    throw new HttpError(401, 'Invalid or expired access token', 'INVALID_TOKEN');
  }

  const { rows } = await db.query(
    `SELECT id, email, display_name, role, status, token_version, created_at
     FROM users WHERE id = $1`,
    [claims.sub],
  );
  const user = rows[0];

  if (!user) {
    throw new HttpError(401, 'Account not found', 'UNAUTHORIZED');
  }
  if (user.status !== 'ACTIVE') {
    throw new HttpError(403, `Account is ${user.status.toLowerCase()}`, 'ACCOUNT_INACTIVE');
  }
  if (claims.tv !== user.token_version) {
    throw new HttpError(401, 'Session has been revoked', 'TOKEN_REVOKED');
  }

  const { rows: settingsRows } = await db.query(
    `SELECT single_device_enforcement FROM app_settings WHERE id = 1`,
  );
  const settings = settingsRows[0];
  const deviceId = cleanString(req.headers['x-device-id'] || '', 128);

  if (user.role === 'CLIENT' && settings?.single_device_enforcement && deviceId) {
    const { rows: devRows } = await db.query(
      `SELECT id, is_revoked, is_blocked FROM devices WHERE id = $1 AND user_id = $2`,
      [deviceId, user.id],
    );
    const dev = devRows[0];
    if (dev) {
      if (dev.is_blocked) {
        throw new HttpError(403, 'This device is blocked by an administrator', 'DEVICE_BLOCKED');
      }
      if (dev.is_revoked) {
        throw new HttpError(403, 'This device binding has been revoked', 'DEVICE_REVOKED');
      }
      await db.query(`UPDATE devices SET last_active_at = NOW() WHERE id = $1`, [dev.id]);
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
