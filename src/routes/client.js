import { authenticateRequest } from '../middleware/auth.js';
import { HttpError, readJsonBody, sendJson } from '../middleware/security.js';
import { generateId } from '../security/crypto.js';
import { cleanString } from '../security/sanitize.js';

export async function handleClientRoutes(req, res, ctx) {
  const { method, pathname, db, config, requestId } = ctx;

  if (method === 'GET' && pathname === '/api/v1/study') {
    const user = authenticateRequest(req, db, config);
    const row = db.prepare(`SELECT * FROM study_progress WHERE user_id = ?`).get(user.id);
    sendJson(
      res,
      200,
      {
        studyProgress: row
          ? {
              studiedIds: JSON.parse(row.studied_ids || '[]'),
              bookmarkedIds: JSON.parse(row.bookmarked_ids || '[]'),
              lastStudiedAt: row.last_studied_at,
            }
          : { studiedIds: [], bookmarkedIds: [], lastStudiedAt: null },
      },
      requestId,
    );
    return true;
  }

  if (method === 'PUT' && pathname === '/api/v1/study') {
    const user = authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 65_536);
    const studiedIds = Array.isArray(body.studiedIds)
      ? body.studiedIds.map((x) => cleanString(x, 100)).filter(Boolean).slice(0, 5000)
      : [];
    const bookmarkedIds = Array.isArray(body.bookmarkedIds)
      ? body.bookmarkedIds.map((x) => cleanString(x, 100)).filter(Boolean).slice(0, 5000)
      : [];
    const lastStudiedAt = cleanString(body.lastStudiedAt, 64) || new Date().toISOString();

    db.prepare(
      `INSERT INTO study_progress (user_id, studied_ids, bookmarked_ids, last_studied_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         studied_ids = excluded.studied_ids,
         bookmarked_ids = excluded.bookmarked_ids,
         last_studied_at = excluded.last_studied_at`,
    ).run(user.id, JSON.stringify(studiedIds), JSON.stringify(bookmarkedIds), lastStudiedAt);

    sendJson(res, 200, { success: true }, requestId);
    return true;
  }

  if (method === 'GET' && pathname === '/api/v1/attempts') {
    const user = authenticateRequest(req, db, config);
    const rows = db
      .prepare(`SELECT * FROM mock_test_attempts WHERE user_id = ? ORDER BY completed_at DESC LIMIT 100`)
      .all(user.id);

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
          answers: JSON.parse(a.answers_json || '[]'),
          completedAt: a.completed_at,
        })),
      },
      requestId,
    );
    return true;
  }

  if (method === 'POST' && pathname === '/api/v1/attempts') {
    const user = authenticateRequest(req, db, config);
    const body = await readJsonBody(req, 65_536);
    const category = cleanString(body.category, 100) || 'ALL';
    const rawAnswers = Array.isArray(body.answers) ? body.answers : [];
    const durationSeconds = Math.max(1, Number.parseInt(String(body.durationSeconds ?? 1), 10) || 1);
    const timeLimitSeconds = Math.max(1, Number.parseInt(String(body.timeLimitSeconds ?? 60), 10) || 60);

    if (rawAnswers.length === 0 || rawAnswers.length > 500) {
      throw new HttpError(400, 'answers must contain between 1 and 500 items', 'INVALID_INPUT');
    }

    // Grade server-side against authoritative question_options when questions exist in DB
    const findCorrectStmt = db.prepare(
      `SELECT id FROM question_options WHERE question_id = ? AND is_correct = 1 LIMIT 1`,
    );
    const settings = db.prepare(`SELECT passing_score_percent FROM app_settings WHERE id = 1`).get();
    const passThreshold = Number(settings?.passing_score_percent ?? 70);

    let correctCount = 0;
    const verifiedAnswers = rawAnswers.map((ans) => {
      const qId = cleanString(ans?.questionId, 100);
      const selectedOptionId = ans?.selectedOptionId ? cleanString(ans.selectedOptionId, 100) : null;
      const dbCorrect = findCorrectStmt.get(qId);
      const correctOptionId = dbCorrect ? dbCorrect.id : cleanString(ans?.correctOptionId, 100);
      const isCorrect = Boolean(selectedOptionId && correctOptionId && selectedOptionId === correctOptionId);
      if (isCorrect) correctCount += 1;
      return { questionId: qId, selectedOptionId, correctOptionId, isCorrect };
    });

    const totalQuestions = verifiedAnswers.length;
    const scorePercent = Math.round((correctCount / totalQuestions) * 100);
    const passed = scorePercent >= passThreshold;
    const id = generateId('att');
    const completedAt = new Date().toISOString();

    db.prepare(
      `INSERT INTO mock_test_attempts
       (id, user_id, category, total_questions, correct_count, score_percent, passed, duration_seconds, time_limit_seconds, answers_json, completed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      user.id,
      category,
      totalQuestions,
      correctCount,
      scorePercent,
      passed ? 1 : 0,
      durationSeconds,
      timeLimitSeconds,
      JSON.stringify(verifiedAnswers),
      completedAt,
    );

    sendJson(
      res,
      201,
      {
        attempt: {
          id,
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
