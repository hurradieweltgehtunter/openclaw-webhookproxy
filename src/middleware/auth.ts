import type { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { config } from '../config';
import { createLogger } from '../services/logger';

const logger = createLogger('Auth');

/**
 * Middleware that authenticates management API requests via Bearer token.
 * Uses SHA-256 hashing + constant-time comparison to prevent timing attacks,
 * including key length oracle attacks.
 */
export function apiKeyAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing or invalid Authorization header. Expected: Bearer <api-key>' });
    return;
  }

  const providedKey = authHeader.slice(7);

  if (!providedKey || providedKey.length === 0) {
    res.status(401).json({ error: 'API key is empty' });
    return;
  }

  // Hash both keys to fixed length before comparison.
  // This prevents length oracle timing attacks — both hashes are always 32 bytes.
  const expectedHash = crypto.createHash('sha256').update(config.apiKey).digest();
  const providedHash = crypto.createHash('sha256').update(providedKey).digest();

  if (!crypto.timingSafeEqual(expectedHash, providedHash)) {
    logger.warn('Failed API key attempt', { ip: req.ip });
    res.status(403).json({ error: 'Invalid API key' });
    return;
  }

  next();
}
