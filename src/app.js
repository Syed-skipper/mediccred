import crypto from 'node:crypto';
import http from 'node:http';
import { openDatabase } from './db/database.js';
import {
  applySecurityHeaders,
  createRateLimiter,
  getClientIp,
  HttpError,
  sendJson,
} from './middleware/security.js';
import { handleAdminRoutes } from './routes/admin.js';
import { handleAuthRoutes } from './routes/auth.js';
import { handleClientRoutes } from './routes/client.js';
import { handleQuestionRoutes } from './routes/questions.js';

export function createApp(config) {
  const db = openDatabase(config.dbPath);
  const checkLimit = createRateLimiter(config.rateLimitWindowMs, config.rateLimitMaxRequests);

  async function handleRequest(req, res) {
    const requestId = crypto.randomUUID();
    applySecurityHeaders(req, res, config);

    if (req.method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    const ip = getClientIp(req, config.trustProxy);
    const rate = checkLimit(`global:${ip}`, config.rateLimitMaxRequests);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      sendJson(res, 429, { error: 'Rate limit exceeded', code: 'RATE_LIMITED', requestId }, requestId);
      return;
    }

    let pathname;
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      pathname = url.pathname;
    } catch {
      sendJson(res, 400, { error: 'Invalid URL', code: 'INVALID_URL', requestId }, requestId);
      return;
    }

    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { status: 'ok', time: new Date().toISOString() }, requestId);
      return;
    }

    const ctx = {
      method: req.method || 'GET',
      pathname,
      db,
      config,
      ip,
      checkLimit,
      requestId,
    };

    try {
      const handled =
        (await handleAuthRoutes(req, res, ctx)) ||
        (await handleQuestionRoutes(req, res, ctx)) ||
        (await handleClientRoutes(req, res, ctx)) ||
        (await handleAdminRoutes(req, res, ctx));

      if (!handled) {
        sendJson(res, 404, { error: 'Endpoint not found', code: 'NOT_FOUND', requestId }, requestId);
      }
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, { error: err.message, code: err.code, requestId }, requestId);
        return;
      }
      // Never leak stack traces or SQL details in API responses
      console.error(`[${requestId}] Unhandled error:`, err);
      sendJson(res, 500, { error: 'Internal server error', code: err.code || 'INTERNAL_ERROR', requestId }, requestId);
    }
  }

  const server = http.createServer(handleRequest);

  // Mitigate Slowloris / slow-body attacks
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  return { server, db, handleRequest };
}
