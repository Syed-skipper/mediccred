import { withTransaction, writeAudit } from '../db/pool.js';
import { authenticateRequest, requireRole } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId, hashPassword, validatePasswordStrength } from '../security/crypto.js';
import { cleanString, isValidEmail } from '../security/sanitize.js';

const VALID_ROLES = new Set(['SUPER_ADMIN', 'ADMIN', 'CLIENT']);
const VALID_STATUSES = new Set(['ACTIVE', 'SUSPENDED', 'DISABLED', 'PENDING']);

export async function handleAdminRoutes(req, res, ctx) {
  const { method, pathname, db, config, ip, requestId } = ctx;

  if (method === 'GET' && pathname === '/api/v1/admin/stats') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const [usersRes, devicesRes, replRes, questionsRes, attemptsRes, bankRes] = await Promise.all([
      db.query(
        `SELECT COUNT(*)::int AS total,
                SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END)::int AS active,
                SUM(CASE WHEN status = 'SUSPENDED' THEN 1 ELSE 0 END)::int AS suspended
         FROM users`,
      ),
      db.query(
        `SELECT COUNT(*)::int AS total,
                SUM(CASE WHEN is_revoked = FALSE AND is_blocked = FALSE THEN 1 ELSE 0 END)::int AS active
         FROM devices`,
      ),
      db.query(`SELECT COUNT(*)::int AS pending FROM device_replacement_requests WHERE status = 'PENDING'`),
      db.query(
        `SELECT COUNT(*)::int AS total,
                SUM(CASE WHEN status = 'PUBLISHED' THEN 1 ELSE 0 END)::int AS published,
                SUM(CASE WHEN status = 'DRAFT' THEN 1 ELSE 0 END)::int AS draft,
                SUM(CASE WHEN status = 'ARCHIVED' THEN 1 ELSE 0 END)::int AS archived
         FROM questions`,
      ),
      db.query(
        `SELECT COUNT(*)::int AS total,
                COALESCE(ROUND(AVG(score_percent)), 0)::int AS avg_score
         FROM mock_test_attempts`,
      ),
      db.query(`SELECT COALESCE(MAX(version), 1)::int AS latest_version FROM question_banks`),
    ]);

    sendJson(
      res,
      200,
      {
        stats: {
          usersTotal: usersRes.rows[0]?.total ?? 0,
          usersActive: usersRes.rows[0]?.active ?? 0,
          usersSuspended: usersRes.rows[0]?.suspended ?? 0,
          devicesTotal: devicesRes.rows[0]?.total ?? 0,
          devicesActive: devicesRes.rows[0]?.active ?? 0,
          pendingReplacements: replRes.rows[0]?.pending ?? 0,
          questionsTotal: questionsRes.rows[0]?.total ?? 0,
          questionsPublished: questionsRes.rows[0]?.published ?? 0,
          questionsDraft: questionsRes.rows[0]?.draft ?? 0,
          questionsArchived: questionsRes.rows[0]?.archived ?? 0,
          totalAttempts: attemptsRes.rows[0]?.total ?? 0,
          avgAttemptScore: attemptsRes.rows[0]?.avg_score ?? 0,
          latestBankVersion: bankRes.rows[0]?.latest_version ?? 1,
        },
      },
      requestId,
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/users') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const [{ rows }, { rows: devRows }, { rows: studyRows }, { rows: attemptRows }] = await Promise.all([
      db.query(
        `SELECT id, email, display_name, role, status, must_change_password, mfa_enabled, last_login_at, created_at
         FROM users ORDER BY created_at DESC`,
      ),
      db.query(`SELECT * FROM devices ORDER BY registered_at DESC`),
      db.query(
        `SELECT user_id,
                SUM(CASE WHEN is_studied THEN 1 ELSE 0 END)::int AS studied_count,
                SUM(CASE WHEN is_bookmarked THEN 1 ELSE 0 END)::int AS bookmarked_count,
                MAX(updated_at) AS last_sync
         FROM study_progress_items GROUP BY user_id`,
      ),
      db.query(
        `SELECT user_id,
                COUNT(*)::int AS attempt_count,
                COALESCE(ROUND(AVG(score_percent)), 0)::int AS avg_score,
                MAX(completed_at) AS last_attempt
         FROM mock_test_attempts GROUP BY user_id`,
      ),
    ]);

    const deviceByUser = new Map();
    for (const d of devRows) {
      if (!deviceByUser.has(d.user_id) || !d.is_revoked) {
        deviceByUser.set(d.user_id, d);
      }
    }
    const studyByUser = new Map(studyRows.map((s) => [s.user_id, s]));
    const attemptByUser = new Map(attemptRows.map((a) => [a.user_id, a]));

    sendJson(
      res,
      200,
      {
        users: rows.map((u) => {
          const d = deviceByUser.get(u.id);
          const s = studyByUser.get(u.id);
          const a = attemptByUser.get(u.id);
          return {
            id: u.id,
            username: u.email.split('@')[0],
            email: u.email,
            displayName: u.display_name,
            role: u.role,
            status: u.status,
            mustChangePassword: Boolean(u.must_change_password),
            mfaEnabled: Boolean(u.mfa_enabled),
            uniqueId: u.id.slice(0, 8).toUpperCase(),
            lastLoginAt: u.last_login_at instanceof Date ? u.last_login_at.toISOString() : u.last_login_at,
            lastSyncAt: s?.last_sync instanceof Date ? s.last_sync.toISOString() : (s?.last_sync ?? null),
            device: d
              ? {
                  id: d.id,
                  deviceLabel: d.device_label,
                  deviceModel: d.device_model,
                  isRevoked: Boolean(d.is_revoked),
                  isBlocked: Boolean(d.is_blocked),
                }
              : null,
            studyProgress: s
              ? { studiedCount: s.studied_count, bookmarkedCount: s.bookmarked_count }
              : { studiedCount: 0, bookmarkedCount: 0 },
            mockTestSummary: a
              ? { attemptCount: a.attempt_count, avgScore: a.avg_score }
              : { attemptCount: 0, avgScore: 0 },
            createdAt: u.created_at instanceof Date ? u.created_at.toISOString() : u.created_at,
          };
        }),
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
    const mustChangePassword = typeof body.mustChangePassword === 'boolean' ? body.mustChangePassword : true;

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
      `INSERT INTO users (id, email, display_name, password_hash, role, status, must_change_password)
       VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6)
       RETURNING created_at`,
      [id, email, displayName, pwHash, role, mustChangePassword],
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
          mustChangePassword,
          mfaEnabled: false,
          uniqueId: id.slice(0, 8).toUpperCase(),
          lastLoginAt: null,
          lastSyncAt: createdAt,
          device: null,
          studyProgress: { studiedCount: 0, bookmarkedCount: 0 },
          mockTestSummary: { attemptCount: 0, avgScore: 0 },
          createdAt,
        },
      },
      requestId,
    );
    return true;
  }

  const userMatch = pathname.match(/^\/api\/v1\/users\/([a-zA-Z0-9_-]+)$/);
  if (method === 'PATCH' && userMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const targetId = userMatch[1];
    const { rows: targetRows } = await db.query(`SELECT * FROM users WHERE id = $1`, [targetId]);
    const target = targetRows[0];
    if (!target) {
      throw new HttpError(404, 'User not found', 'NOT_FOUND');
    }
    if ((target.role === 'ADMIN' || target.role === 'SUPER_ADMIN') && caller.role !== 'SUPER_ADMIN') {
      throw new HttpError(403, 'Only SUPER_ADMIN can edit administrator accounts', 'FORBIDDEN');
    }

    const body = await readJsonBody(req, 8192);
    const displayName = body.displayName !== undefined ? cleanString(body.displayName, 100) : target.display_name;
    let nextRole = target.role;
    if (body.role !== undefined && VALID_ROLES.has(body.role) && body.role !== target.role) {
      if (caller.role !== 'SUPER_ADMIN') {
        throw new HttpError(403, 'Only SUPER_ADMIN can change user roles', 'FORBIDDEN');
      }
      nextRole = body.role;
    }

    await db.query(
      `UPDATE users SET display_name = $1, role = $2, updated_at = NOW() WHERE id = $3`,
      [displayName, nextRole, targetId],
    );
    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Updated user profile/role',
      target: target.email,
      detail: `role=${nextRole}`,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  const userResetPwMatch = pathname.match(/^\/api\/v1\/users\/([a-zA-Z0-9_-]+)\/reset-password$/);
  if (method === 'POST' && userResetPwMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const targetId = userResetPwMatch[1];
    const { rows: targetRows } = await db.query(`SELECT id, email, role FROM users WHERE id = $1`, [targetId]);
    const target = targetRows[0];
    if (!target) {
      throw new HttpError(404, 'User not found', 'NOT_FOUND');
    }
    if ((target.role === 'ADMIN' || target.role === 'SUPER_ADMIN') && caller.role !== 'SUPER_ADMIN') {
      throw new HttpError(403, 'Only SUPER_ADMIN can reset administrator passwords', 'FORBIDDEN');
    }

    const body = await readJsonBody(req, 4096);
    const tempPassword = typeof body.temporaryPassword === 'string' ? body.temporaryPassword : '';
    const pwErr = validatePasswordStrength(tempPassword);
    if (pwErr) {
      throw new HttpError(400, pwErr, 'WEAK_PASSWORD');
    }

    const pwHash = await hashPassword(tempPassword);
    await db.query(
      `UPDATE users
       SET password_hash = $1, must_change_password = TRUE, token_version = token_version + 1, updated_at = NOW()
       WHERE id = $2`,
      [pwHash, targetId],
    );
    await db.query(`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, [
      targetId,
    ]);
    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Reset user password',
      target: target.email,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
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

  if (method === 'GET' && pathname === '/api/v1/device-replacements') {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const { rows } = await db.query(
      `SELECT r.*, u.email AS user_email, u.display_name AS user_name
       FROM device_replacement_requests r
       JOIN users u ON r.user_id = u.id
       ORDER BY r.created_at DESC LIMIT 100`,
    );
    sendJson(
      res,
      200,
      {
        requests: rows.map((r) => ({
          id: r.id,
          userId: r.user_id,
          userEmail: r.user_email,
          userName: r.user_name,
          newDeviceId: r.new_device_id,
          deviceLabel: r.device_label,
          deviceModel: r.device_model,
          osVersion: r.os_version,
          reason: r.reason,
          status: r.status,
          createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
        })),
      },
      requestId,
    );
    return true;
  }

  const replApproveMatch = pathname.match(/^\/api\/v1\/device-replacements\/([a-zA-Z0-9_-]+)\/approve$/);
  if (method === 'POST' && replApproveMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const reqId = replApproveMatch[1];
    const targetEmail = await withTransaction(db, async (client) => {
      const { rows } = await client.query(
        `SELECT r.*, u.email FROM device_replacement_requests r JOIN users u ON r.user_id = u.id WHERE r.id = $1`,
        [reqId],
      );
      const r = rows[0];
      if (!r) throw new HttpError(404, 'Replacement request not found', 'NOT_FOUND');
      if (r.status !== 'PENDING') throw new HttpError(400, 'Request already reviewed', 'INVALID_STATE');

      await client.query(`UPDATE devices SET is_revoked = TRUE WHERE user_id = $1`, [r.user_id]);
      await client.query(
        `INSERT INTO devices (id, user_id, device_label, device_model, os_version, public_key_spki, last_active_at, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
         ON CONFLICT (id) DO UPDATE SET
           user_id = EXCLUDED.user_id,
           is_revoked = FALSE,
           is_blocked = FALSE,
           device_label = EXCLUDED.device_label,
           public_key_spki = COALESCE(EXCLUDED.public_key_spki, devices.public_key_spki),
           last_active_at = NOW()`,
        [r.new_device_id, r.user_id, r.device_label, r.device_model, r.os_version, r.new_public_key_spki],
      );
      await client.query(
        `UPDATE device_replacement_requests SET status = 'APPROVED', reviewed_by = $1, reviewed_at = NOW() WHERE id = $2`,
        [caller.email, reqId],
      );
      return r.email;
    });

    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Approved device replacement',
      target: targetEmail,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  const replRejectMatch = pathname.match(/^\/api\/v1\/device-replacements\/([a-zA-Z0-9_-]+)\/reject$/);
  if (method === 'POST' && replRejectMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const reqId = replRejectMatch[1];
    const resUpd = await db.query(
      `UPDATE device_replacement_requests
       SET status = 'REJECTED', reviewed_by = $1, reviewed_at = NOW()
       WHERE id = $2 AND status = 'PENDING'`,
      [caller.email, reqId],
    );
    if (resUpd.rowCount === 0) {
      throw new HttpError(404, 'Pending replacement request not found', 'NOT_FOUND');
    }
    await writeAudit(db, {
      actorId: caller.id,
      actorEmail: caller.email,
      action: 'Rejected device replacement',
      target: reqId,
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
          offlineAuthTtlDays: Number(row.offline_auth_ttl_days ?? 7),
          studySetSize: Number(row.study_set_size ?? 100),
          requireMfaForAdmins: Boolean(row.require_mfa_for_admins),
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
      (typeof body.singleDeviceEnforcement === 'boolean' ||
        typeof body.offlineCacheEnabled === 'boolean' ||
        typeof body.offlineAuthTtlDays === 'number' ||
        typeof body.requireMfaForAdmins === 'boolean') &&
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
    const offlineAuthTtlDays =
      typeof body.offlineAuthTtlDays === 'number'
        ? Math.min(30, Math.max(1, Math.round(body.offlineAuthTtlDays)))
        : Number(current.offline_auth_ttl_days ?? 7);
    const studySetSize =
      typeof body.studySetSize === 'number'
        ? Math.min(500, Math.max(10, Math.round(body.studySetSize)))
        : Number(current.study_set_size ?? 100);
    const requireMfaForAdmins =
      typeof body.requireMfaForAdmins === 'boolean'
        ? body.requireMfaForAdmins
        : Boolean(current.require_mfa_for_admins);

    await db.query(
      `UPDATE app_settings
       SET passing_score_percent = $1, default_mock_count = $2, seconds_per_question = $3,
           default_language = $4, single_device_enforcement = $5, offline_cache_enabled = $6,
           offline_auth_ttl_days = $7, study_set_size = $8, require_mfa_for_admins = $9, updated_at = NOW()
       WHERE id = 1`,
      [
        passingScore,
        defaultMockCount,
        secondsPerQuestion,
        defaultLanguage,
        singleDevice,
        offlineCache,
        offlineAuthTtlDays,
        studySetSize,
        requireMfaForAdmins,
      ],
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
          offlineAuthTtlDays,
          studySetSize,
          requireMfaForAdmins,
        },
      },
      requestId,
    );
    return true;
  }

  return false;
}
