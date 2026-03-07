import { Router, type Request, type Response } from 'express';
import { routeStore } from '../services/routeStore';
import { apiKeyAuth } from '../middleware/auth';
import { apiRateLimiter } from '../middleware/rateLimiter';
import { validateCreateRoute, validateUpdateRoute } from '../middleware/validation';
import { RouteNotFoundError, RouteConflictError } from '../errors';
import type { WebhookRoute } from '../types';

/**
 * Redacts the hmacSecret from a route for API responses.
 * Returns a copy with hmacSecret replaced by a boolean indicator.
 */
function redactRouteSecret(route: WebhookRoute): Omit<WebhookRoute, 'hmacSecret'> & { hmacSecretSet: boolean } {
  const { hmacSecret, ...rest } = route;
  return { ...rest, hmacSecretSet: hmacSecret !== null };
}

/** UUID v4 format regex for route ID parameter validation */
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const router = Router();

// All management routes require API key auth and rate limiting
router.use(apiRateLimiter);
router.use(apiKeyAuth);

/**
 * Validates that the :id parameter is a valid UUID v4 format.
 */
function validateRouteId(req: Request, res: Response): string | null {
  const id = req.params.id as string;
  if (!UUID_REGEX.test(id)) {
    res.status(400).json({ error: 'Invalid route ID format (expected UUID)' });
    return null;
  }
  return id;
}

/**
 * GET /api/routes
 * List all configured webhook routes.
 */
router.get('/routes', (_req: Request, res: Response): void => {
  const routes = routeStore.getAll().map(redactRouteSecret);
  res.json({ count: routes.length, routes });
});

/**
 * GET /api/routes/:id
 * Get a single route by ID.
 */
router.get('/routes/:id', (req: Request, res: Response): void => {
  const id = validateRouteId(req, res);
  if (!id) return;

  const route = routeStore.getById(id);
  if (!route) {
    res.status(404).json({ error: 'Route not found' });
    return;
  }
  res.json(redactRouteSecret(route));
});

/**
 * POST /api/routes
 * Create a new webhook route.
 */
router.post('/routes', validateCreateRoute, async (req: Request, res: Response): Promise<void> => {
  try {
    const route = await routeStore.create(req.body);
    res.status(201).json(redactRouteSecret(route));
  } catch (err: unknown) {
    if (err instanceof RouteConflictError) {
      res.status(409).json({ error: 'A route with this path already exists' });
    } else {
      console.error('[Management] Failed to create route:', err instanceof Error ? err.message : 'Unknown error');
      res.status(500).json({ error: 'Failed to create route' });
    }
  }
});

/**
 * PUT /api/routes/:id
 * Update an existing webhook route.
 */
router.put('/routes/:id', validateUpdateRoute, async (req: Request, res: Response): Promise<void> => {
  const id = validateRouteId(req, res);
  if (!id) return;

  try {
    const route = await routeStore.update(id, req.body);
    res.json(redactRouteSecret(route));
  } catch (err: unknown) {
    if (err instanceof RouteNotFoundError) {
      res.status(404).json({ error: 'Route not found' });
    } else if (err instanceof RouteConflictError) {
      res.status(409).json({ error: 'A route with this path already exists' });
    } else {
      console.error('[Management] Failed to update route:', err instanceof Error ? err.message : 'Unknown error');
      res.status(500).json({ error: 'Failed to update route' });
    }
  }
});

/**
 * DELETE /api/routes/:id
 * Delete a webhook route.
 */
router.delete('/routes/:id', async (req: Request, res: Response): Promise<void> => {
  const id = validateRouteId(req, res);
  if (!id) return;

  try {
    await routeStore.delete(id);
    res.status(204).send();
  } catch (err: unknown) {
    if (err instanceof RouteNotFoundError) {
      res.status(404).json({ error: 'Route not found' });
    } else {
      console.error('[Management] Failed to delete route:', err instanceof Error ? err.message : 'Unknown error');
      res.status(500).json({ error: 'Failed to delete route' });
    }
  }
});

export default router;
