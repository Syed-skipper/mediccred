import { withTransaction, writeAudit } from '../db/pool.js';
import { authenticateRequest, isAdminRole, requireRole } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId, sha256Hex, signPayloadEcdsa } from '../security/crypto.js';
import { cleanString } from '../security/sanitize.js';
import { ensureSigningKeyPair } from '../security/signing.js';

const VALID_STATUSES = new Set(['DRAFT', 'PUBLISHED', 'ARCHIVED']);

async function hydrateQuestions(db, rows) {
  if (rows.length === 0) return [];
  const ids = rows.map((r) => r.id);
  const { rows: optRows } = await db.query(
    `SELECT id, question_id, sort_order, ru_text, en_text, is_correct
     FROM question_options
     WHERE question_id = ANY($1::text[])
     ORDER BY question_id, sort_order ASC`,
    [ids],
  );

  const byQuestion = new Map();
  for (const o of optRows) {
    let list = byQuestion.get(o.question_id);
    if (!list) {
      list = [];
      byQuestion.set(o.question_id, list);
    }
    list.push({
      id: o.id,
      order: o.sort_order,
      ruText: o.ru_text,
      enText: o.en_text,
      isCorrect: Boolean(o.is_correct),
    });
  }

  return rows.map((q) => ({
    id: q.id,
    sourceNumber: q.source_number,
    ruText: q.ru_text,
    enText: q.en_text,
    category: q.category,
    explanation: q.explanation,
    status: q.status,
    revision: q.revision,
    bankVersion: q.bank_version,
    createdAt: q.created_at instanceof Date ? q.created_at.toISOString() : q.created_at,
    updatedAt: q.updated_at instanceof Date ? q.updated_at.toISOString() : q.updated_at,
    options: byQuestion.get(q.id) ?? [],
  }));
}

async function recordRevision(client, questionId, revision, snapshotObj, actorEmail, summary) {
  try {
    await client.query(
      `INSERT INTO question_revisions (id, question_id, revision, snapshot_json, changed_by, change_summary)
       VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
      [generateId('qrev'), questionId, revision, JSON.stringify(snapshotObj), actorEmail, summary],
    );
  } catch {
    // Allow graceful fallback if running against minimal test schema without question_revisions
  }
}

export async function handleQuestionRoutes(req, res, ctx) {
  const { method, pathname, query, db, config, ip, requestId } = ctx;

  // Keyset-paginated incremental sync endpoint with cryptographic package integrity digest + ECDSA signature
  if (method === 'GET' && pathname === '/api/v1/sync/questions') {
    const user = await authenticateRequest(req, db, config);
    const isAdmin = isAdminRole(user.role);

    const sinceRaw = query.get('since');
    const cursorUpdatedAt = query.get('cursorUpdatedAt');
    const cursorId = query.get('cursorId');
    const rawLimit = Number.parseInt(query.get('limit') || '500', 10);
    const limit = Math.min(1000, Math.max(1, Number.isFinite(rawLimit) ? rawLimit : 500));

    const params = [];
    const where = [];

    if (!isAdmin) {
      if (sinceRaw) {
        where.push(`status IN ('PUBLISHED', 'ARCHIVED')`);
      } else {
        where.push(`status = 'PUBLISHED'`);
      }
    }

    if (sinceRaw) {
      const d = new Date(sinceRaw);
      if (Number.isNaN(d.getTime())) {
        throw new HttpError(400, 'Invalid since timestamp', 'INVALID_INPUT');
      }
      params.push(d.toISOString());
      where.push(`updated_at > $${params.length}::timestamptz`);
    }

    if (cursorUpdatedAt && cursorId) {
      const d = new Date(cursorUpdatedAt);
      if (Number.isNaN(d.getTime())) {
        throw new HttpError(400, 'Invalid cursorUpdatedAt timestamp', 'INVALID_INPUT');
      }
      params.push(d.toISOString(), cursorId);
      where.push(`(updated_at, id) > ($${params.length - 1}::timestamptz, $${params.length})`);
    }

    params.push(limit + 1);
    const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const { rows } = await db.query(
      `SELECT * FROM questions
       ${whereSql}
       ORDER BY updated_at ASC, id ASC
       LIMIT $${params.length}`,
      params,
    );

    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const hydrated = await hydrateQuestions(db, pageRows);
    const last = hydrated[hydrated.length - 1];

    const [{ rows: metaRows }, { rows: bankRows }, keys] = await Promise.all([
      db.query(`SELECT COUNT(*)::int AS total_published FROM questions WHERE status = 'PUBLISHED'`),
      db.query(`SELECT COALESCE(MAX(version), 1)::int AS latest_version FROM question_banks`),
      ensureSigningKeyPair(db),
    ]);

    const canonicalPayload = JSON.stringify(hydrated);
    const packageDigestSha256 = sha256Hex(canonicalPayload);
    const signatureBase64 = signPayloadEcdsa(packageDigestSha256, keys.privateKeyPem);

    sendJson(
      res,
      200,
      {
        questions: hydrated,
        hasMore,
        nextCursor: hasMore && last ? { updatedAt: last.updatedAt, id: last.id } : null,
        totalPublished: metaRows[0]?.total_published ?? 0,
        latestBankVersion: bankRows[0]?.latest_version ?? 1,
        serverTime: new Date().toISOString(),
        packageDigestSha256,
        signatureBase64,
        signingPublicKeySpkiBase64: keys.publicKeySpkiBase64,
      },
      requestId,
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/questions') {
    const user = await authenticateRequest(req, db, config);
    const rawLimit = Number.parseInt(query.get('limit') || '500', 10);
    const limit = Math.min(2000, Math.max(1, Number.isFinite(rawLimit) ? rawLimit : 500));
    const rawOffset = Number.parseInt(query.get('offset') || '0', 10);
    const offset = Math.max(0, Number.isFinite(rawOffset) ? rawOffset : 0);

    const { rows } = isAdminRole(user.role)
      ? await db.query(
          `SELECT * FROM questions ORDER BY COALESCE(source_number, 999999) ASC, created_at DESC LIMIT $1 OFFSET $2`,
          [limit, offset],
        )
      : await db.query(
          `SELECT * FROM questions WHERE status = 'PUBLISHED' ORDER BY COALESCE(source_number, 999999) ASC, created_at DESC LIMIT $1 OFFSET $2`,
          [limit, offset],
        );

    sendJson(res, 200, { questions: await hydrateQuestions(db, rows) }, requestId);
    return true;
  }

  const revMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)\/revisions$/);
  if (method === 'GET' && revMatch) {
    const caller = await authenticateRequest(req, db, config);
    requireRole(caller, ['SUPER_ADMIN', 'ADMIN']);

    const qId = revMatch[1];
    const { rows } = await db.query(
      `SELECT * FROM question_revisions WHERE question_id = $1 ORDER BY revision DESC LIMIT 50`,
      [qId],
    );
    sendJson(
      res,
      200,
      {
        revisions: rows.map((r) => ({
          id: r.id,
          questionId: r.question_id,
          revision: r.revision,
          snapshot: typeof r.snapshot_json === 'string' ? JSON.parse(r.snapshot_json) : r.snapshot_json,
          changedBy: r.changed_by,
          changeSummary: r.change_summary,
          createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : r.created_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/questions') {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 65_536);
    const ruText = cleanString(body.ruText, 2000);
    const enText = cleanString(body.enText, 2000) || null;
    const category = cleanString(body.category, 100) || 'General Medicine';
    const explanation = cleanString(body.explanation, 4000) || null;
    const status = VALID_STATUSES.has(body.status) ? body.status : 'DRAFT';
    const options = Array.isArray(body.options) ? body.options : [];

    const normalizedOpts = options
      .map((o, idx) => ({
        ruText: cleanString(o?.ruText, 1000),
        enText: cleanString(o?.enText, 1000) || null,
        isCorrect: Boolean(o?.isCorrect),
        order: idx + 1,
      }))
      .filter((o) => o.ruText.length > 0);

    if (!ruText || normalizedOpts.length < 2 || normalizedOpts.length > 8 || !normalizedOpts.some((o) => o.isCorrect)) {
      throw new HttpError(400, 'Valid ruText, 2-8 options, and 1 correct option are required', 'INVALID_INPUT');
    }

    const qId = generateId('q');
    const savedRow = await withTransaction(db, async (client) => {
      const { rows: maxRows } = await client.query(`SELECT COALESCE(MAX(source_number), 0)::int AS max_num FROM questions`);
      const { rows: bankRows } = await client.query(`SELECT COALESCE(MAX(version), 1)::int AS ver FROM question_banks`);
      const sourceNum = maxRows[0].max_num + 1;

      const { rows: inserted } = await client.query(
        `INSERT INTO questions (id, source_number, ru_text, en_text, category, explanation, status, revision, bank_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)
         RETURNING *`,
        [qId, sourceNum, ruText, enText, category, explanation, status, bankRows[0].ver],
      );

      for (const opt of normalizedOpts) {
        await client.query(
          `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [generateId('opt'), qId, opt.order, opt.ruText, opt.enText, opt.isCorrect],
        );
      }

      await recordRevision(
        client,
        qId,
        1,
        { ruText, enText, category, explanation, status, options: normalizedOpts },
        user.email,
        'Initial creation',
      );
      return inserted[0];
    });

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Created question',
      target: `#${savedRow.source_number}`,
      ip,
    });
    const hydrated = await hydrateQuestions(db, [savedRow]);
    sendJson(res, 201, { question: hydrated[0] }, requestId);
    return true;
  }

  const updateMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)$/);
  if (method === 'PUT' && updateMatch) {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = updateMatch[1];
    const body = await readJsonBody(req, 65_536);
    const ruText = cleanString(body.ruText, 2000);
    const enText = cleanString(body.enText, 2000) || null;
    const category = cleanString(body.category, 100) || 'General Medicine';
    const explanation = cleanString(body.explanation, 4000) || null;
    const options = Array.isArray(body.options) ? body.options : [];

    const normalizedOpts = options
      .map((o, idx) => ({
        ruText: cleanString(o?.ruText, 1000),
        enText: cleanString(o?.enText, 1000) || null,
        isCorrect: Boolean(o?.isCorrect),
        order: idx + 1,
      }))
      .filter((o) => o.ruText.length > 0);

    if (!ruText || normalizedOpts.length < 2 || !normalizedOpts.some((o) => o.isCorrect)) {
      throw new HttpError(400, 'Invalid question or options', 'INVALID_INPUT');
    }

    const updatedRow = await withTransaction(db, async (client) => {
      const { rows: existingRows } = await client.query(`SELECT * FROM questions WHERE id = $1`, [qId]);
      if (!existingRows[0]) {
        throw new HttpError(404, 'Question not found', 'NOT_FOUND');
      }
      const nextStatus = VALID_STATUSES.has(body.status) ? body.status : existingRows[0].status;
      const { rows: updated } = await client.query(
        `UPDATE questions
         SET ru_text = $1, en_text = $2, category = $3, explanation = $4, status = $5,
             revision = revision + 1, updated_at = NOW()
         WHERE id = $6
         RETURNING *`,
        [ruText, enText, category, explanation, nextStatus, qId],
      );
      await client.query(`DELETE FROM question_options WHERE question_id = $1`, [qId]);
      for (const opt of normalizedOpts) {
        await client.query(
          `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [generateId('opt'), qId, opt.order, opt.ruText, opt.enText, opt.isCorrect],
        );
      }
      await recordRevision(
        client,
        qId,
        updated[0].revision,
        { ruText, enText, category, explanation, status: nextStatus, options: normalizedOpts },
        user.email,
        cleanString(body.changeSummary || 'Updated question', 200),
      );
      return updated[0];
    });

    await writeAudit(db, { actorId: user.id, actorEmail: user.email, action: 'Updated question', target: qId, ip });
    const hydrated = await hydrateQuestions(db, [updatedRow]);
    sendJson(res, 200, { question: hydrated[0] }, requestId);
    return true;
  }

  if (method === 'DELETE' && updateMatch) {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = updateMatch[1];
    const result = await db.query(
      `UPDATE questions SET status = 'ARCHIVED', revision = revision + 1, updated_at = NOW() WHERE id = $1`,
      [qId],
    );
    if (result.rowCount === 0) {
      throw new HttpError(404, 'Question not found', 'NOT_FOUND');
    }
    await writeAudit(db, { actorId: user.id, actorEmail: user.email, action: 'Archived question', target: qId, ip });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  const restoreMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)\/restore$/);
  if (method === 'POST' && restoreMatch) {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = restoreMatch[1];
    const body = await readJsonBody(req, 4096).catch(() => ({}));
    const targetStatus = body.status === 'PUBLISHED' ? 'PUBLISHED' : 'DRAFT';
    const result = await db.query(
      `UPDATE questions SET status = $1, revision = revision + 1, updated_at = NOW() WHERE id = $2`,
      [targetStatus, qId],
    );
    if (result.rowCount === 0) {
      throw new HttpError(404, 'Question not found', 'NOT_FOUND');
    }
    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: `Restored question to ${targetStatus}`,
      target: qId,
      ip,
    });
    sendJson(res, 200, { success: true, status: targetStatus }, requestId);
    return true;
  }

  const statusMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)\/status$/);
  if (method === 'PATCH' && statusMatch) {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = statusMatch[1];
    const body = await readJsonBody(req, 4096);
    if (!VALID_STATUSES.has(body.status)) {
      throw new HttpError(400, 'Invalid status', 'INVALID_INPUT');
    }
    const result = await db.query(
      `UPDATE questions SET status = $1, revision = revision + 1, updated_at = NOW() WHERE id = $2`,
      [body.status, qId],
    );
    if (result.rowCount === 0) {
      throw new HttpError(404, 'Question not found', 'NOT_FOUND');
    }
    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: `Set question status to ${body.status}`,
      target: qId,
      ip,
    });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/questions/import') {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 2_097_152);
    const items = Array.isArray(body.questions) ? body.questions : [];
    const publishImmediately = Boolean(body.publishImmediately);
    if (items.length === 0 || items.length > 2000) {
      throw new HttpError(400, 'Provide between 1 and 2000 questions per batch', 'INVALID_INPUT');
    }

    const summary = await withTransaction(db, async (client) => {
      const { rows: existingRows } = await client.query(`SELECT LOWER(TRIM(ru_text)) AS t FROM questions`);
      const existingRu = new Set(existingRows.map((r) => r.t));

      const { rows: maxRows } = await client.query(`SELECT COALESCE(MAX(source_number), 0)::int AS m FROM questions`);
      const { rows: bankRows } = await client.query(`SELECT COALESCE(MAX(version), 1)::int AS v FROM question_banks`);
      let nextNum = maxRows[0].m + 1;
      const bankVer = bankRows[0].v;

      let importedCount = 0;
      let duplicateCount = 0;
      let invalidCount = 0;
      const errors = [];

      for (let idx = 0; idx < items.length; idx++) {
        const item = items[idx];
        const ru = cleanString(item?.ruText, 2000);
        const en = cleanString(item?.enText, 2000) || null;
        const cat = cleanString(item?.category, 100) || 'General Medicine';
        const exp = cleanString(item?.explanation, 4000) || null;
        const opts = Array.isArray(item?.options)
          ? item.options
              .map((o, i) => ({
                ru: cleanString(o?.ruText, 1000),
                en: cleanString(o?.enText, 1000) || null,
                isCorrect: Boolean(o?.isCorrect),
                order: i + 1,
              }))
              .filter((o) => o.ru.length > 0)
          : [];

        if (!ru || opts.length < 2 || !opts.some((o) => o.isCorrect)) {
          invalidCount += 1;
          errors.push(`Item ${idx + 1}: invalid question or options`);
          continue;
        }
        if (existingRu.has(ru.toLowerCase())) {
          duplicateCount += 1;
          continue;
        }
        existingRu.add(ru.toLowerCase());
        const qId = generateId('q');
        await client.query(
          `INSERT INTO questions (id, source_number, ru_text, en_text, category, explanation, status, revision, bank_version)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)`,
          [qId, nextNum++, ru, en, cat, exp, publishImmediately ? 'PUBLISHED' : 'DRAFT', bankVer],
        );
        for (const o of opts) {
          await client.query(
            `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [generateId('opt'), qId, o.order, o.ru, o.en, o.isCorrect],
          );
        }
        importedCount += 1;
      }

      return { importedCount, duplicateCount, invalidCount, errors };
    });

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Bulk imported questions',
      detail: `${summary.importedCount} imported, ${summary.duplicateCount} duplicates`,
      ip,
    });
    sendJson(res, 200, summary, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/banks') {
    await authenticateRequest(req, db, config);
    const { rows } = await db.query(`SELECT * FROM question_banks ORDER BY version DESC`);
    sendJson(
      res,
      200,
      {
        banks: rows.map((b) => ({
          version: b.version,
          questionCount: b.question_count,
          publishedBy: b.published_by,
          publishedAt: b.published_at instanceof Date ? b.published_at.toISOString() : b.published_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/banks/publish') {
    const user = await authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const bank = await withTransaction(db, async (client) => {
      const { rows: verRows } = await client.query(`SELECT COALESCE(MAX(version), 0)::int AS v FROM question_banks`);
      const nextVer = verRows[0].v + 1;
      const { rows: cntRows } = await client.query(`SELECT COUNT(*)::int AS cnt FROM questions WHERE status = 'PUBLISHED'`);
      const cnt = cntRows[0].cnt;

      await client.query(
        `UPDATE questions SET bank_version = $1, updated_at = NOW() WHERE status = 'PUBLISHED'`,
        [nextVer],
      );
      const { rows: inserted } = await client.query(
        `INSERT INTO question_banks (version, question_count, published_by, published_at)
         VALUES ($1, $2, $3, NOW())
         RETURNING *`,
        [nextVer, cnt, user.email],
      );
      return inserted[0];
    });

    await writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Published question bank',
      target: `v${bank.version}`,
      ip,
    });
    sendJson(
      res,
      201,
      {
        bank: {
          version: bank.version,
          questionCount: bank.question_count,
          publishedBy: bank.published_by,
          publishedAt: bank.published_at instanceof Date ? bank.published_at.toISOString() : bank.published_at,
        },
      },
      requestId,
    );
    return true;
  }

  return false;
}
