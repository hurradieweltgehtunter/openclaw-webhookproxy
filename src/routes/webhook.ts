import { Router, type Request, type Response } from 'express';
import { routeStore } from '../services/routeStore';
import { forwardWebhook } from '../services/proxy';
import { verifyHmacSignature } from '../services/hmac';
import { webhookRateLimiter } from '../middleware/rateLimiter';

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

  // Verify HTTP method is allowed for this route
  if (!route.methods.includes(req.method.toUpperCase())) {
    res.status(405).json({ error: `Method ${req.method} not allowed for this webhook route` });
    return;
  }

  // Verify HMAC signature if configured for this route
  if (route.hmacSecret) {
    const hmacResult = verifyHmacSignature(req, route);
    if (!hmacResult.valid) {
      console.warn(`[Webhook] HMAC verification failed for route "${route.path}": ${hmacResult.error}`);
      res.status(401).json({ error: 'Webhook signature verification failed' });
      return;
    }
  }

  try {
    const result = await forwardWebhook(req, route);

    // Forward select response headers from upstream
    const safeHeaders = ['content-type', 'x-request-id'];
    for (const header of safeHeaders) {
      if (result.headers[header]) {
        res.setHeader(header, result.headers[header]);
      }
    }

    res.status(result.status).send(result.body);
  } catch (err) {
    console.error('[Webhook] Unexpected error forwarding webhook:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Internal proxy error' });
  }
});

export default router;
