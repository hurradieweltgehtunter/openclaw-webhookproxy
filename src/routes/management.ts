import { Router, type Request, type Response } from 'express';
import { routeStore } from '../services/routeStore';
import { apiKeyAuth } from '../middleware/auth';
import { apiRateLimiter } from '../middleware/rateLimiter';
import { validateCreateRoute, validateUpdateRoute } from '../middleware/validation';
import { RouteNotFoundError, RouteConflictError } from '../errors';
import { createLogger } from '../services/logger';
import type { WebhookRoute } from '../types';

const logger = createLogger('Management');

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
router.get('/routes', (req: Request, res: Response): void => {
  const routes = routeStore.getAll().map(redactRouteSecret);
  logger.info('Listed routes', { method: req.method, path: req.path, action: 'list', status: 200, count: routes.length });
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
    logger.info('Route not found', { method: req.method, path: req.path, action: 'get', status: 404, routeId: id });
    res.status(404).json({ error: 'Route not found' });
    return;
  }
  logger.info('Retrieved route', { method: req.method, path: req.path, action: 'get', status: 200, routeId: id });
  res.json(redactRouteSecret(route));
});

/**
 * POST /api/routes
 * Create a new webhook route.
 */
router.post('/routes', validateCreateRoute, async (req: Request, res: Response): Promise<void> => {
  try {
    const route = await routeStore.create(req.body);
    logger.info('Created route', { method: req.method, path: req.path, action: 'create', status: 201, routeId: route.id, routeName: route.name });
    res.status(201).json(redactRouteSecret(route));
  } catch (err: unknown) {
    if (err instanceof RouteConflictError) {
      logger.warn('Route creation conflict', { method: req.method, path: req.path, action: 'create', status: 409 });
      res.status(409).json({ error: 'A route with this path already exists' });
    } else {
      logger.error('Failed to create route', { method: req.method, path: req.path, action: 'create', status: 500, error: err instanceof Error ? err.message : 'Unknown error' });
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
    logger.info('Updated route', { method: req.method, path: req.path, action: 'update', status: 200, routeId: id, routeName: route.name });
    res.json(redactRouteSecret(route));
  } catch (err: unknown) {
    if (err instanceof RouteNotFoundError) {
      logger.info('Route not found for update', { method: req.method, path: req.path, action: 'update', status: 404, routeId: id });
      res.status(404).json({ error: 'Route not found' });
    } else if (err instanceof RouteConflictError) {
      logger.warn('Route update conflict', { method: req.method, path: req.path, action: 'update', status: 409, routeId: id });
      res.status(409).json({ error: 'A route with this path already exists' });
    } else {
      logger.error('Failed to update route', { method: req.method, path: req.path, action: 'update', status: 500, routeId: id, error: err instanceof Error ? err.message : 'Unknown error' });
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
    logger.info('Deleted route', { method: req.method, path: req.path, action: 'delete', status: 204, routeId: id });
    res.status(204).send();
  } catch (err: unknown) {
    if (err instanceof RouteNotFoundError) {
      logger.info('Route not found for delete', { method: req.method, path: req.path, action: 'delete', status: 404, routeId: id });
      res.status(404).json({ error: 'Route not found' });
    } else {
      logger.error('Failed to delete route', { method: req.method, path: req.path, action: 'delete', status: 500, routeId: id, error: err instanceof Error ? err.message : 'Unknown error' });
      res.status(500).json({ error: 'Failed to delete route' });
    }
  }
});

export default router;
