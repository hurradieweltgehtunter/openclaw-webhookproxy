import { Router, type Request, type Response } from 'express';
import { routeStore } from '../services/routeStore';
import { forwardWebhook } from '../services/proxy';
import { verifyHmacSignature } from '../services/hmac';
import { webhookRateLimiter } from '../middleware/rateLimiter';
import { createLogger } from '../services/logger';

const logger = createLogger('Webhook');
const router = Router();

// Apply rate limiting to all webhook routes
router.use(webhookRateLimiter);

/**
 * Wildcard webhook handler.
 * Matches any path under /webhooks/{*path} and looks up the route by path segment.
 * Express 5 wildcard returns an array of path segments.
 *
 * Supports: GET, POST, PUT, PATCH, DELETE
 */
router.all('/{*path}', async (req: Request, res: Response): Promise<void> => {
  const startTime = Date.now();

  // Express 5 wildcard params return an array of path segments
  const rawPath = (req.params as Record<string, string | string[]>).path;
  const routePath = (Array.isArray(rawPath) ? rawPath.join('/') : String(rawPath || '')).replace(/^\//, '');

  if (!routePath || routePath.trim().length === 0) {
    res.status(404).json({ error: 'No webhook route specified' });
    return;
  }

  // Limit path length to prevent abuse
  if (routePath.length > 256) {
    res.status(414).json({ error: 'Request path too long' });
    return;
  }

  // Look up the route — O(1) via path index
  const route = routeStore.getByPath(routePath.toLowerCase());

  if (!route) {
    // Return generic 404 — do NOT leak whether the path exists but is inactive
    res.status(404).json({ error: 'Webhook route not found' });
    return;
  }

  logger.info('Received webhook request', {
    method: req.method,
    path: routePath,
    route: route.name,
  });

  // Verify HTTP method is allowed for this route
  if (!route.methods.includes(req.method.toUpperCase())) {
    res.status(405).json({ error: `Method ${req.method} not allowed for this webhook route` });
    return;
  }

  // Verify HMAC signature if configured for this route
  let hmacVerified: boolean | null = null;
  if (route.hmacSecret) {
    const hmacResult = verifyHmacSignature(req, route);
    hmacVerified = hmacResult.valid;
    if (!hmacResult.valid) {
      logger.warn('HMAC verification failed', { route: route.path, error: hmacResult.error });
      res.status(401).json({ error: 'Webhook signature verification failed' });
      return;
    }
  }

  try {
    const result = await forwardWebhook(req, route);
    const durationMs = Date.now() - startTime;

    // Forward select response headers from upstream
    const safeHeaders = ['content-type', 'x-request-id'];
    for (const header of safeHeaders) {
      if (result.headers[header]) {
        res.setHeader(header, result.headers[header]);
      }
    }

    // Log at appropriate level based on status code
    const meta: Record<string, unknown> = {
      method: req.method,
      path: routePath,
      route: route.name,
      status: result.status,
      durationMs,
    };
    if (hmacVerified !== null) {
      meta.hmacVerified = hmacVerified;
    }

    if (result.status >= 500) {
      logger.error('Upstream returned server error', meta);
    } else if (result.status >= 400) {
      logger.warn('Upstream returned client error', meta);
    } else {
      logger.info('Forwarded request', meta);
    }

    res.status(result.status).send(result.body);
  } catch (err) {
    const durationMs = Date.now() - startTime;
    logger.error('Unexpected error forwarding webhook', {
      method: req.method,
      path: routePath,
      route: route.name,
      durationMs,
      error: err instanceof Error ? err.message : 'Unknown error',
    });
    res.status(500).json({ error: 'Internal proxy error' });
  }
});

export default router;
