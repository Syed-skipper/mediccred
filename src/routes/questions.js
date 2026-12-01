import { writeAudit } from '../db/database.js';
import { authenticateRequest, isAdminRole, requireRole } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId } from '../security/crypto.js';
import { cleanString } from '../security/sanitize.js';

const VALID_STATUSES = new Set(['DRAFT', 'PUBLISHED', 'ARCHIVED']);

function hydrateQuestions(db, rows) {
  if (rows.length === 0) return [];
  const optStmt = db.prepare(
    `SELECT id, question_id, sort_order, ru_text, en_text, is_correct
     FROM question_options WHERE question_id = ? ORDER BY sort_order ASC`,
  );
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
    createdAt: q.created_at,
    updatedAt: q.updated_at,
    options: optStmt.all(q.id).map((o) => ({
      id: o.id,
      order: o.sort_order,
      ruText: o.ru_text,
      enText: o.en_text,
      isCorrect: Boolean(o.is_correct),
    })),
  }));
}

export async function handleQuestionRoutes(req, res, ctx) {
  const { method, pathname, db, config, ip, requestId } = ctx;

  if (method === 'GET' && pathname === '/api/v1/questions') {
    const user = authenticateRequest(req, db, config);
    const rows = isAdminRole(user.role)
      ? db.prepare(`SELECT * FROM questions ORDER BY COALESCE(source_number, 999999) ASC, created_at DESC`).all()
      : db
          .prepare(
            `SELECT * FROM questions WHERE status = 'PUBLISHED' ORDER BY COALESCE(source_number, 999999) ASC, created_at DESC`,
          )
          .all();

    sendJson(res, 200, { questions: hydrateQuestions(db, rows) }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/questions') {
    const user = authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 65_536);
    const ruText = cleanString(body.ruText, 2000);
    const enText = cleanString(body.enText, 2000) || null;
    const category = cleanString(body.category, 100) || 'General Medicine';
    const explanation = cleanString(body.explanation, 4000) || null;
    const status = VALID_STATUSES.has(body.status) ? body.status : 'DRAFT';
    const options = Array.isArray(body.options) ? body.options : [];

    if (!ruText || options.length < 2 || options.length > 8) {
      throw new HttpError(400, 'ruText and 2-8 options are required', 'INVALID_INPUT');
    }
    const normalizedOpts = options
      .map((o, idx) => ({
        ruText: cleanString(o?.ruText, 1000),
        enText: cleanString(o?.enText, 1000) || null,
        isCorrect: Boolean(o?.isCorrect),
        order: idx + 1,
      }))
      .filter((o) => o.ruText.length > 0);

    if (normalizedOpts.length < 2 || !normalizedOpts.some((o) => o.isCorrect)) {
      throw new HttpError(400, 'At least 2 non-empty options and 1 correct option required', 'INVALID_INPUT');
    }

    const maxRow = db.prepare(`SELECT COALESCE(MAX(source_number), 0) AS max_num FROM questions`).get();
    const bankRow = db.prepare(`SELECT COALESCE(MAX(version), 1) AS ver FROM question_banks`).get();
    const qId = generateId('q');
    const sourceNum = Number(maxRow.max_num) + 1;
    const nowIso = new Date().toISOString();

    db.exec('BEGIN');
    try {
      db.prepare(
        `INSERT INTO questions (id, source_number, ru_text, en_text, category, explanation, status, revision, bank_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      ).run(qId, sourceNum, ruText, enText, category, explanation, status, bankRow.ver, nowIso, nowIso);

      const insOpt = db.prepare(
        `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
         VALUES (?, ?, ?, ?, ?, ?)`,
      );
      for (const opt of normalizedOpts) {
        insOpt.run(generateId('opt'), qId, opt.order, opt.ruText, opt.enText, opt.isCorrect ? 1 : 0);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    writeAudit(db, { actorId: user.id, actorEmail: user.email, action: 'Created question', target: `#${sourceNum}`, ip });
    const saved = db.prepare(`SELECT * FROM questions WHERE id = ?`).get(qId);
    sendJson(res, 201, { question: hydrateQuestions(db, [saved])[0] }, requestId);
    return true;
  }

  const updateMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)$/);
  if (method === 'PUT' && updateMatch) {
    const user = authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = updateMatch[1];
    const existing = db.prepare(`SELECT * FROM questions WHERE id = ?`).get(qId);
    if (!existing) {
      throw new HttpError(404, 'Question not found', 'NOT_FOUND');
    }

    const body = await readJsonBody(req, 65_536);
    const ruText = cleanString(body.ruText, 2000);
    const enText = cleanString(body.enText, 2000) || null;
    const category = cleanString(body.category, 100) || 'General Medicine';
    const explanation = cleanString(body.explanation, 4000) || null;
    const status = VALID_STATUSES.has(body.status) ? body.status : existing.status;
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

    const nowIso = new Date().toISOString();
    db.exec('BEGIN');
    try {
      db.prepare(
        `UPDATE questions
         SET ru_text = ?, en_text = ?, category = ?, explanation = ?, status = ?, revision = revision + 1, updated_at = ?
         WHERE id = ?`,
      ).run(ruText, enText, category, explanation, status, nowIso, qId);

      db.prepare(`DELETE FROM question_options WHERE question_id = ?`).run(qId);
      const insOpt = db.prepare(
        `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
         VALUES (?, ?, ?, ?, ?, ?)`,
      );
      for (const opt of normalizedOpts) {
        insOpt.run(generateId('opt'), qId, opt.order, opt.ruText, opt.enText, opt.isCorrect ? 1 : 0);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    writeAudit(db, { actorId: user.id, actorEmail: user.email, action: 'Updated question', target: qId, ip });
    const updated = db.prepare(`SELECT * FROM questions WHERE id = ?`).get(qId);
    sendJson(res, 200, { question: hydrateQuestions(db, [updated])[0] }, requestId);
    return true;
  }

  const statusMatch = pathname.match(/^\/api\/v1\/questions\/([a-zA-Z0-9_-]+)\/status$/);
  if (method === 'PATCH' && statusMatch) {
    const user = authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const qId = statusMatch[1];
    const body = await readJsonBody(req, 4096);
    if (!VALID_STATUSES.has(body.status)) {
      throw new HttpError(400, 'Invalid status', 'INVALID_INPUT');
    }
    const resUpdate = db
      .prepare(`UPDATE questions SET status = ?, updated_at = ? WHERE id = ?`)
      .run(body.status, new Date().toISOString(), qId);
    if (resUpdate.changes === 0) {
      throw new HttpError(404, 'Question not found', 'NOT_FOUND');
    }
    writeAudit(db, { actorId: user.id, actorEmail: user.email, action: `Set question status to ${body.status}`, target: qId, ip });
    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/questions/import') {
    const user = authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const body = await readJsonBody(req, 1_048_576);
    const items = Array.isArray(body.questions) ? body.questions : [];
    const publishImmediately = Boolean(body.publishImmediately);
    if (items.length === 0 || items.length > 1000) {
      throw new HttpError(400, 'Provide between 1 and 1000 questions', 'INVALID_INPUT');
    }

    const existingRu = new Set(
      db.prepare(`SELECT LOWER(TRIM(ru_text)) AS t FROM questions`).all().map((r) => r.t),
    );
    let nextNum = Number(db.prepare(`SELECT COALESCE(MAX(source_number), 0) AS m FROM questions`).get().m) + 1;
    const bankVer = Number(db.prepare(`SELECT COALESCE(MAX(version), 1) AS v FROM question_banks`).get().v);
    const nowIso = new Date().toISOString();

    let importedCount = 0;
    let duplicateCount = 0;
    let invalidCount = 0;
    const errors = [];

    const insQ = db.prepare(
      `INSERT INTO questions (id, source_number, ru_text, en_text, category, explanation, status, revision, bank_version, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
    );
    const insOpt = db.prepare(
      `INSERT INTO question_options (id, question_id, sort_order, ru_text, en_text, is_correct)
       VALUES (?, ?, ?, ?, ?, ?)`,
    );

    db.exec('BEGIN');
    try {
      items.forEach((item, idx) => {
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
          return;
        }
        if (existingRu.has(ru.toLowerCase())) {
          duplicateCount += 1;
          return;
        }
        existingRu.add(ru.toLowerCase());
        const qId = generateId('q');
        insQ.run(
          qId,
          nextNum++,
          ru,
          en,
          cat,
          exp,
          publishImmediately ? 'PUBLISHED' : 'DRAFT',
          bankVer,
          nowIso,
          nowIso,
        );
        for (const o of opts) {
          insOpt.run(generateId('opt'), qId, o.order, o.ru, o.en, o.isCorrect ? 1 : 0);
        }
        importedCount += 1;
      });
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Bulk imported questions',
      detail: `${importedCount} imported, ${duplicateCount} duplicates`,
      ip,
    });
    sendJson(res, 200, { importedCount, duplicateCount, invalidCount, errors }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/banks') {
    authenticateRequest(req, db, config);
    const banks = db.prepare(`SELECT * FROM question_banks ORDER BY version DESC`).all().map((b) => ({
      version: b.version,
      questionCount: b.question_count,
      publishedBy: b.published_by,
      publishedAt: b.published_at,
    }));
    sendJson(res, 200, { banks }, requestId);
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/banks/publish') {
    const user = authenticateRequest(req, db, config);
    requireRole(user, ['SUPER_ADMIN', 'ADMIN']);

    const nextVer = Number(db.prepare(`SELECT COALESCE(MAX(version), 0) AS v FROM question_banks`).get().v) + 1;
    const nowIso = new Date().toISOString();
    const countRow = db.prepare(`SELECT COUNT(*) AS cnt FROM questions WHERE status = 'PUBLISHED'`).get();

    db.exec('BEGIN');
    try {
      db.prepare(`UPDATE questions SET bank_version = ?, updated_at = ? WHERE status = 'PUBLISHED'`).run(nextVer, nowIso);
      db.prepare(
        `INSERT INTO question_banks (version, question_count, published_by, published_at) VALUES (?, ?, ?, ?)`,
      ).run(nextVer, Number(countRow.cnt), user.email, nowIso);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    writeAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'Published question bank',
      target: `v${nextVer}`,
      ip,
    });
    sendJson(
      res,
      201,
      {
        bank: {
          version: nextVer,
          questionCount: Number(countRow.cnt),
          publishedBy: user.email,
          publishedAt: nowIso,
        },
      },
      requestId,
    );
    return true;
  }

  return false;
}
