import crypto from 'node:crypto';
import http from 'node:http';
import { createPool } from './db/pool.js';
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

export function createApp(config, customDb = null) {
  const db = customDb || createPool(config);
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
    let query;
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      pathname = url.pathname;
      query = url.searchParams;
    } catch {
      sendJson(res, 400, { error: 'Invalid URL', code: 'INVALID_URL', requestId }, requestId);
      return;
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && (pathname === '/health' || pathname === '/')) {
      if (req.method === 'HEAD') {
        res.statusCode = 200;
        res.end();
        return;
      }
      sendJson(res, 200, { status: 'ok', time: new Date().toISOString() }, requestId);
      return;
    }

    const ctx = {
      method: req.method || 'GET',
      pathname,
      query,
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
        const body = { error: err.message, code: err.code, requestId };
        if (err.details !== undefined) body.details = err.details;
        sendJson(res, err.status, body, requestId);
        return;
      }
      console.error(`[${requestId}] Unhandled error:`, err);
      sendJson(res, 500, { error: 'Internal server error', code: 'INTERNAL_ERROR', requestId }, requestId);
    }
  }

  const server = http.createServer(handleRequest);
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  // Exceed OkHttp's idle timeout margin to prevent unexpected EOF on keep-alive reuse
  server.keepAliveTimeout = 65_000;

  return { server, db, handleRequest };
}
