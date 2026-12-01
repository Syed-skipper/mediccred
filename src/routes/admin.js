import { writeAudit } from '../db/pool.js';
import { authenticateRequest, requireRole } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId, hashPassword, validatePasswordStrength } from '../security/crypto.js';
import { cleanString, isValidEmail } from '../security/sanitize.js';

const VALID_ROLES = new Set(['SUPER_ADMIN', 'ADMIN', 'CLIENT']);
const VALID_STATUSES = new Set(['ACTIVE', 'SUSPENDED', 'DISABLED', 'PENDING']);

export async function handleAdminRoutes(req, res, ctx) {
  const { method, pathname, db, config, ip, requestId } = ctx;

  if (method === 'GET' && pathname === '/api/v1/users') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const { rows } = await db.query(
      `SELECT id, email, display_name, role, status, last_login_at, created_at FROM users ORDER BY created_at DESC`,
    );

    sendJson(
      res,
      200,
      {
        users: rows.map((u) => ({
          id: u.id,
          username: u.email.split('@')[0],
          email: u.email,
          displayName: u.display_name,
          role: u.role,
          status: u.status,
          uniqueId: u.id.slice(0, 8).toUpperCase(),
          lastLoginAt: u.last_login_at instanceof Date ? u.last_login_at.toISOString() : u.last_login_at,
          lastSyncAt: null,
          device: null,
          studyProgress: null,
          mockTestSummary: null,
          createdAt: u.created_at instanceof Date ? u.created_at.toISOString() : u.created_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/users') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 16_384);
    const email = cleanString(body.email, 254).toLowerCase();
    const displayName = cleanString(body.displayName, 100);
    const password = typeof body.password === 'string' ? body.password : '';
    const role = VALID_ROLES.has(body.role) ? body.role : 'CLIENT';

    if ((role === 'ADMIN' || role === 'SUPER_ADMIN') && caller.role !== 'SUPER_ADMIN') {
      throw new HttpError(403, 'Only SUPER_ADMIN can create administrator accounts', 'FORBIDDEN');
    }
    if (!isValidEmail(email)) {
      throw new HttpError(400, 'Valid email is required', 'INVALID_INPUT');
    }
    const pwErr = validatePasswordStrength(password);
    if (pwErr) {
      throw new HttpError(400, pwErr, 'WEAK_PASSWORD');
    }

    const { rows: existsRows } = await db.query(`SELECT id FROM users WHERE email = $1`, [email]);
    if (existsRows.length > 0) {
      throw new HttpError(409, 'Email is already registered', 'CONFLICT');
    }

    const id = generateId('usr');
    const pwHash = await hashPassword(password);
    const { rows: inserted } = await db.query(
      `INSERT INTO users (id, email, display_name, password_hash, role, status)
       VALUES ($1, $2, $3, $4, $5, 'ACTIVE')
       RETURNING created_at`,
      [id, email, displayName, pwHash, role],
    );
    const createdAt =
      inserted[0].created_at instanceof Date ? inserted[0].created_at.toISOString() : inserted[0].created_at;

    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Created user account',
      target: email,
      detail: role,
      ip,
    });

    sendJson(
      res,
      201,
      {
        user: {
          id,
          username: email.split('@')[0],
          email,
          displayName,
          role,
          status: 'ACTIVE',
          uniqueId: id.slice(0, 8).toUpperCase(),
          lastLoginAt: null,
          lastSyncAt: createdAt,
          device: null,
          studyProgress: null,
          mockTestSummary: null,
          createdAt,
        },
      },
      requestId,
    );
    return true;
  }

  const userStatusMatch = pathname.match(/^\/api\/v1\/users\/([a-zA-Z0-9_-]+)\/status$/);
  if (method === 'PATCH' && userStatusMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const targetId = userStatusMatch[1];
    if (targetId === caller.id) {
      throw new HttpError(400, 'Cannot modify your own status here', 'INVALID_INPUT');
    }

    const { rows: targetRows } = await db.query(`SELECT id, email, role FROM users WHERE id = $1`, [targetId]);
    const target = targetRows[0];
    if (!target) {
      throw new HttpError(404, 'User not found', 'NOT_FOUND');
    }
    if ((target.role === 'ADMIN' || target.role === 'SUPER_ADMIN') && caller.role !== 'SUPER_ADMIN') {
      throw new HttpError(403, 'Only SUPER_ADMIN can modify administrator accounts', 'FORBIDDEN');
    }

    const body = await readJsonBody(req, 4096);
    if (!VALID_STATUSES.has(body.status)) {
      throw new HttpError(400, 'Invalid account status', 'INVALID_INPUT');
    }

    await db.query(`UPDATE users SET status = $1, token_version = token_version + 1, updated_at = NOW() WHERE id = $2`, [
      body.status,
      targetId,
    ]);
    if (body.status !== 'ACTIVE') {
      await db.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
        targetId,
      ]);
    }

    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: `Set user status to ${body.status}`,
      target: target.email,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/devices') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const { rows } = await db.query(
      `SELECT d.*, u.email AS user_email
       FROM devices d JOIN users u ON d.user_id = u.id
       ORDER BY d.registered_at DESC`,
    );

    sendJson(
      res,
      200,
      {
        devices: rows.map((d) => ({
          id: d.id,
          userId: d.user_id,
          userEmail: d.user_email,
          deviceLabel: d.device_label,
          deviceModel: d.device_model,
          osVersion: d.os_version,
          isRevoked: Boolean(d.is_revoked),
          isBlocked: Boolean(d.is_blocked),
          lastActiveAt: d.last_active_at instanceof Date ? d.last_active_at.toISOString() : d.last_active_at,
          registeredAt: d.registered_at instanceof Date ? d.registered_at.toISOString() : d.registered_at,
        })),
      },
      requestId,
    );
    return true;
  }

  const deviceMatch = pathname.match(/^\/api\/v1\/devices\/([a-zA-Z0-9_-]+)$/);
  if (method === 'PATCH' && deviceMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const deviceId = deviceMatch[1];
    const body = await readJsonBody(req, 4096);
    const { rows: existingRows } = await db.query(`SELECT * FROM devices WHERE id = $1`, [deviceId]);
    const existing = existingRows[0];
    if (!existing) {
      throw new HttpError(404, 'Device not found', 'NOT_FOUND');
    }

    const isRevoked = typeof body.isRevoked === 'boolean' ? body.isRevoked : existing.is_revoked;
    const isBlocked = typeof body.isBlocked === 'boolean' ? body.isBlocked : existing.is_blocked;

    await db.query(`UPDATE devices SET is_revoked = $1, is_blocked = $2 WHERE id = $3`, [
      isRevoked,
      isBlocked,
      deviceId,
    ]);
    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Updated device restrictions',
      target: deviceId,
      detail: `revoked=${isRevoked}, blocked=${isBlocked}`,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'DELETE' && deviceMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const deviceId = deviceMatch[1];
    const resDel = await db.query(`DELETE FROM devices WHERE id = $1`, [deviceId]);
    if (resDel.rowCount === 0) {
      throw new HttpError(404, 'Device not found', 'NOT_FOUND');
    }
    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Reset device binding',
      target: deviceId,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/audit') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const { rows } = await db.query(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200`);
    sendJson(
      res,
      200,
      {
        auditLogs: rows.map((r) => ({
          id: r.id,
          actorId: r.actor_id || '',
          actorEmail: r.actor_email,
          action: r.action,
          target: r.target,
          detail: r.detail,
          createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/settings') {
    await authenticateRequest(req, db, config);
    const { rows } = await db.query(`SELECT * FROM app_settings WHERE id = 1`);
    const row = rows[0];
    sendJson(
      res,
      200,
      {
        settings: {
          passingScorePercent: row.passing_score_percent,
          defaultMockCount: row.default_mock_count,
          secondsPerQuestion: row.seconds_per_question,
          defaultLanguage: row.default_language,
          singleDeviceEnforcement: Boolean(row.single_device_enforcement),
          offlineCacheEnabled: Boolean(row.offline_cache_enabled),
        },
      },
      requestId,
    );
    return true;
  }

  if (method === 'PATCH' && pathname === '/api/v1/settings') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 8192);
    const { rows } = await db.query(`SELECT * FROM app_settings WHERE id = 1`);
    const current = rows[0];

    if (
      (typeof body.singleDeviceEnforcement === 'boolean' || typeof body.offlineCacheEnabled === 'boolean') &&
      caller.role !== 'SUPER_ADMIN'
    ) {
      throw new HttpError(403, 'Only SUPER_ADMIN can update security settings', 'FORBIDDEN');
    }

    const passingScore =
      typeof body.passingScorePercent === 'number'
        ? Math.min(100, Math.max(1, Math.round(body.passingScorePercent)))
        : current.passing_score_percent;
    const defaultMockCount =
      typeof body.defaultMockCount === 'number'
        ? Math.min(500, Math.max(1, Math.round(body.defaultMockCount)))
        : current.default_mock_count;
    const secondsPerQuestion =
      typeof body.secondsPerQuestion === 'number'
        ? Math.min(600, Math.max(10, Math.round(body.secondsPerQuestion)))
        : current.seconds_per_question;
    const defaultLanguage = ['BOTH', 'RU', 'EN'].includes(body.defaultLanguage)
      ? body.defaultLanguage
      : current.default_language;
    const singleDevice =
      typeof body.singleDeviceEnforcement === 'boolean'
        ? body.singleDeviceEnforcement
        : current.single_device_enforcement;
    const offlineCache =
      typeof body.offlineCacheEnabled === 'boolean'
        ? body.offlineCacheEnabled
        : current.offline_cache_enabled;

    await db.query(
      `UPDATE app_settings
       SET passing_score_percent = $1, default_mock_count = $2, seconds_per_question = $3,
           default_language = $4, single_device_enforcement = $5, offline_cache_enabled = $6, updated_at = NOW()
       WHERE id = 1`,
      [passingScore, defaultMockCount, secondsPerQuestion, defaultLanguage, singleDevice, offlineCache],
    );

    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Updated application settings',
      ip,
    });

    sendJson(
      res,
      200,
      {
        settings: {
          passingScorePercent: passingScore,
          defaultMockCount,
          secondsPerQuestion,
          defaultLanguage,
          singleDeviceEnforcement: Boolean(singleDevice),
          offlineCacheEnabled: Boolean(offlineCache),
        },
      },
      requestId,
    );
    return true;
  }

  return false;
}
