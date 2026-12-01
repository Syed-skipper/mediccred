import { withTransaction } from '../db/pool.js';
import { authenticateRequest } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId } from '../security/crypto.js';
import { cleanString } from '../security/sanitize.js';

export async function handleClientRoutes(req, res, ctx) {
  const { method, pathname, db, config, requestId } = ctx;

  // Incremental, conflict-resolved study progress sync (Last-Write-Wins per question item)
  if (method === 'POST' && pathname === '/api/v1/study/sync') {
    const user = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 524_288);
    const incoming = Array.isArray(body.items) ? body.items : [];
    const sinceRaw = typeof body.since === 'string' ? body.since : null;

    if (incoming.length > 5000) {
      throw new HttpError(400, 'Maximum 5000 study items per sync batch', 'INVALID_INPUT');
    }

    await withTransaction(db, async (client) => {
      for (const item of incoming) {
        const qId = cleanString(item?.questionId, 128);
        if (!qId) continue;
        const isStudied = Boolean(item?.isStudied);
        const isBookmarked = Boolean(item?.isBookmarked);
        const parsedDate = item?.updatedAt ? new Date(item.updatedAt) : new Date();
        const updatedAt = Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString();

        // Only upsert if the question exists; resolve conflicts by newest timestamp
        await client.query(
          `INSERT INTO study_progress_items (user_id, question_id, is_studied, is_bookmarked, updated_at)
           SELECT $1, id, $3, $4, $5::timestamptz
           FROM questions WHERE id = $2
           ON CONFLICT (user_id, question_id) DO UPDATE SET
             is_studied = EXCLUDED.is_studied,
             is_bookmarked = EXCLUDED.is_bookmarked,
             updated_at = EXCLUDED.updated_at
           WHERE EXCLUDED.updated_at >= study_progress_items.updated_at`,
          [user.id, qId, isStudied, isBookmarked, updatedAt],
        );
      }
    });

    const params = [user.id];
    let sinceClause = '';
    if (sinceRaw) {
      const d = new Date(sinceRaw);
      if (!Number.isNaN(d.getTime())) {
        params.push(d.toISOString());
        sinceClause = `AND updated_at > $2::timestamptz`;
      }
    }

    const { rows } = await db.query(
      `SELECT question_id, is_studied, is_bookmarked, updated_at
       FROM study_progress_items
       WHERE user_id = $1 ${sinceClause}
       ORDER BY updated_at ASC`,
      params,
    );

    sendJson(
      res,
      200,
      {
        serverTime: new Date().toISOString(),
        items: rows.map((r) => ({
          questionId: r.question_id,
          isStudied: Boolean(r.is_studied),
          isBookmarked: Boolean(r.is_bookmarked),
          updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : r.updated_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/study') {
    const user = await authenticateRequest(req, db, config);
    const { rows } = await db.query(
      `SELECT question_id, is_studied, is_bookmarked, updated_at
       FROM study_progress_items WHERE user_id = $1`,
      [user.id],
    );

    const studiedIds = [];
    const bookmarkedIds = [];
    let lastStudiedAt = null;
    for (const r of rows) {
      if (r.is_studied) studiedIds.push(r.question_id);
      if (r.is_bookmarked) bookmarkedIds.push(r.question_id);
      const iso = r.updated_at instanceof Date ? r.updated_at.toISOString() : r.updated_at;
      if (!lastStudiedAt || iso > lastStudiedAt) lastStudiedAt = iso;
    }

    sendJson(
      res,
      200,
      {
        studyProgress: { studiedIds, bookmarkedIds, lastStudiedAt },
      },
      requestId,
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/attempts') {
    const user = await authenticateRequest(req, db, config);
    const { rows } = await db.query(
      `SELECT * FROM mock_test_attempts WHERE user_id = $1 ORDER BY completed_at DESC LIMIT 100`,
      [user.id],
    );

    sendJson(
      res,
      200,
      {
        attempts: rows.map((a) => ({
          id: a.id,
          userId: a.user_id,
          category: a.category,
          totalQuestions: a.total_questions,
          correctCount: a.correct_count,
          scorePercent: a.score_percent,
          passed: Boolean(a.passed),
          durationSeconds: a.duration_seconds,
          timeLimitSeconds: a.time_limit_seconds,
          answers: Array.isArray(a.answers_json) ? a.answers_json : [],
          completedAt: a.completed_at instanceof Date ? a.completed_at.toISOString() : a.completed_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/attempts') {
    const user = await authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 131_072);
    const clientAttemptId = cleanString(body.id || '', 128) || generateId('att');
    const category = cleanString(body.category, 100) || 'ALL';
    const rawAnswers = Array.isArray(body.answers) ? body.answers : [];
    const durationSeconds = Math.max(1, Number.parseInt(String(body.durationSeconds ?? 1), 10) || 1);
    const timeLimitSeconds = Math.max(1, Number.parseInt(String(body.timeLimitSeconds ?? 60), 10) || 60);
    const completedAtRaw = body.completedAt ? new Date(body.completedAt) : new Date();
    const completedAt = Number.isNaN(completedAtRaw.getTime())
      ? new Date().toISOString()
      : completedAtRaw.toISOString();

    if (rawAnswers.length === 0 || rawAnswers.length > 500) {
      throw new HttpError(400, 'answers must contain between 1 and 500 items', 'INVALID_INPUT');
    }

    // Check idempotency: if this offline attempt was already uploaded, return it cleanly
    const { rows: existingRows } = await db.query(
      `SELECT * FROM mock_test_attempts WHERE id = $1 AND user_id = $2`,
      [clientAttemptId, user.id],
    );
    if (existingRows[0]) {
      const a = existingRows[0];
      sendJson(
        res,
        200,
        {
          attempt: {
            id: a.id,
            userId: a.user_id,
            category: a.category,
            totalQuestions: a.total_questions,
            correctCount: a.correct_count,
            scorePercent: a.score_percent,
            passed: Boolean(a.passed),
            durationSeconds: a.duration_seconds,
            timeLimitSeconds: a.time_limit_seconds,
            answers: Array.isArray(a.answers_json) ? a.answers_json : [],
            completedAt: a.completed_at instanceof Date ? a.completed_at.toISOString() : a.completed_at,
          },
        },
        requestId,
      );
      return true;
    }

    const qIds = rawAnswers.map((a) => cleanString(a?.questionId, 128)).filter(Boolean);
    const { rows: correctOpts } = await db.query(
      `SELECT question_id, id FROM question_options WHERE question_id = ANY($1::text[]) AND is_correct = TRUE`,
      [qIds],
    );
    const correctByQ = new Map(correctOpts.map((r) => [r.question_id, r.id]));

    const { rows: settingsRows } = await db.query(`SELECT passing_score_percent FROM app_settings WHERE id = 1`);
    const passThreshold = Number(settingsRows[0]?.passing_score_percent ?? 70);

    let correctCount = 0;
    const verifiedAnswers = rawAnswers.map((ans) => {
      const qId = cleanString(ans?.questionId, 128);
      const selectedOptionId = ans?.selectedOptionId ? cleanString(ans.selectedOptionId, 128) : null;
      const correctOptionId = correctByQ.get(qId) || cleanString(ans?.correctOptionId, 128);
      const isCorrect = Boolean(selectedOptionId && correctOptionId && selectedOptionId === correctOptionId);
      if (isCorrect) correctCount += 1;
      return { questionId: qId, selectedOptionId, correctOptionId, isCorrect };
    });

    const totalQuestions = verifiedAnswers.length;
    const scorePercent = Math.round((correctCount / totalQuestions) * 100);
    const passed = scorePercent >= passThreshold;

    await db.query(
      `INSERT INTO mock_test_attempts
       (id, user_id, category, total_questions, correct_count, score_percent, passed, duration_seconds, time_limit_seconds, answers_json, completed_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::timestamptz)
       ON CONFLICT (id) DO NOTHING`,
      [
        clientAttemptId,
        user.id,
        category,
        totalQuestions,
        correctCount,
        scorePercent,
        passed,
        durationSeconds,
        timeLimitSeconds,
        JSON.stringify(verifiedAnswers),
        completedAt,
      ],
    );

    sendJson(
      res,
      201,
      {
        attempt: {
          id: clientAttemptId,
          userId: user.id,
          category,
          totalQuestions,
          correctCount,
          scorePercent,
          passed,
          durationSeconds,
          timeLimitSeconds,
          answers: verifiedAnswers,
          completedAt,
        },
      },
      requestId,
    );
    return true;
  }

  return false;
}
