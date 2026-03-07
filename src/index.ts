import express from 'express';
import { config, validateConfig } from './config';
import { routeStore } from './services/routeStore';
import { securityHeaders, noCache } from './middleware/security';
import { initializeHostAllowlist, hostAllowlistGuard } from './middleware/hostAllowlist';
import webhookRoutes from './routes/webhook';
import managementRoutes from './routes/management';

/**
 * OpenClaw Webhook Proxy
 *
 * A secure webhook proxy that receives webhooks from external platforms,
 * injects the x-openclaw-token header, and forwards them to OpenClaw.
 */
async function main(): Promise<void> {
  // Validate required configuration
  validateConfig();

  // Initialize the persistent route store and host allowlist
  await routeStore.initialize();
  await initializeHostAllowlist();

  const app = express();

  // Trust Railway's reverse proxy for correct IP detection
  app.set('trust proxy', 1);

  // Global security middleware
  app.use(securityHeaders);

  // Body parsing chain: JSON (with raw body preservation), URL-encoded, text, then raw catch-all.
  // Order matters — each parser skips if body was already parsed.
  // The verify callback preserves raw bytes for HMAC signature integrity on JSON bodies.
  app.use(express.json({
    limit: config.maxBodySize,
    verify: (_req, _res, buf) => {
      // Preserve raw bytes so the proxy can forward them without re-serialization.
      // This is critical for webhook signature verification (HMAC) at the upstream.
      (_req as express.Request & { rawBody?: Buffer }).rawBody = buf;
    },
  }));
  app.use(express.urlencoded({
    extended: false,
    limit: config.maxBodySize,
    verify: (_req, _res, buf) => {
      (_req as express.Request & { rawBody?: Buffer }).rawBody = buf;
    },
  }));
  app.use(express.text({
    type: 'text/*',
    limit: config.maxBodySize,
    verify: (_req, _res, buf) => {
      (_req as express.Request & { rawBody?: Buffer }).rawBody = buf;
    },
  }));
  // Catch-all: parse any remaining content-type as raw Buffer
  app.use(express.raw({ type: () => true, limit: config.maxBodySize }));

  // Health check endpoint (unauthenticated, for Railway health checks)
  // Only returns minimal status — no operational metadata on public endpoint
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  // Mount route handlers
  // noCache is applied only to management routes, not webhook responses
  app.use('/webhooks', webhookRoutes);
  app.use('/api', hostAllowlistGuard, noCache, managementRoutes);

  // Catch-all 404 for unknown routes
  app.use((_req: express.Request, res: express.Response) => {
    res.status(404).json({ error: 'Not found' });
  });

  // Global error handler — must have exactly 4 params for Express to recognize it
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error(`[Server] Unhandled error on ${_req.method} ${_req.originalUrl}:`, err.message);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  const server = app.listen(config.port, () => {
    console.log(`[Server] Webhook proxy running on port ${config.port}`);
    console.log(`[Server] Environment: ${config.nodeEnv}`);
    console.log(`[Server] Routes loaded: ${routeStore.getAll().length}`);
    console.log(`[Server] Webhook endpoint: POST /webhooks/<route-path>`);
    console.log(`[Server] Management API: /api/routes (Bearer auth required)`);
    if (config.allowedManagementHosts) {
      console.log(`[Server] Management API restricted to: ${config.allowedManagementHosts.join(', ')}`);
    }
  });

  // Graceful shutdown — finish in-flight requests before exiting
  const shutdown = (signal: string) => {
    console.log(`[Server] ${signal} received, shutting down gracefully`);
    server.close(() => {
      console.log('[Server] All connections closed');
      process.exit(0);
    });
    // Force exit after 10 seconds if connections don't close
    setTimeout(() => {
      console.error('[Server] Forced shutdown after timeout');
      process.exit(1);
    }, 10_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

main().catch((err) => {
  console.error('[Server] Fatal startup error:', err.message);
  process.exit(1);
});
