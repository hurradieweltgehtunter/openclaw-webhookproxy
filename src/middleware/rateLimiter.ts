import rateLimit from 'express-rate-limit';
import { config } from '../config';

/**
 * Rate limiter for webhook ingestion endpoints.
 * More permissive — webhooks can come in bursts.
 */
export const webhookRateLimiter = rateLimit({
  windowMs: config.rateLimitWebhookWindowMinutes * 60 * 1000,
  max: config.rateLimitWebhookMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many webhook requests. Please retry later.' },
  // With trust proxy set, req.ip already handles X-Forwarded-For
  validate: { trustProxy: false, xForwardedForHeader: false },
});

/**
 * Rate limiter for management API endpoints.
 * More restrictive to prevent brute-force attacks on API key.
 */
export const apiRateLimiter = rateLimit({
  windowMs: config.rateLimitApiWindowMinutes * 60 * 1000,
  max: config.rateLimitApiMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many API requests. Please retry later.' },
  validate: { trustProxy: false, xForwardedForHeader: false },
});
