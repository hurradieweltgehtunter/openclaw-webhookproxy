import path from 'path';
import type { LogLevel } from './services/logger';

/** Valid log level values */
const VALID_LOG_LEVELS = new Set<string>(['debug', 'info', 'warn', 'error']);

/**
 * Parses and validates the LOG_LEVEL environment variable.
 * @returns A valid LogLevel, defaulting to 'info' if unset or invalid
 */
function parseLogLevel(envVar: string | undefined): LogLevel {
  const raw = envVar?.toLowerCase().trim();
  if (raw && VALID_LOG_LEVELS.has(raw)) {
    return raw as LogLevel;
  }
  return 'info';
}

/**
 * Parses an integer from an environment variable with a default fallback.
 * @throws {Error} if the value is not a valid finite number or below minimum
 */
function parseIntEnv(envVar: string | undefined, defaultValue: number, name: string, min?: number): number {
  if (!envVar) return defaultValue;
  const parsed = parseInt(envVar, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new Error(`${name} must be a non-negative integer, got: "${envVar}"`);
  }
  if (min !== undefined && parsed < min) {
    throw new Error(`${name} must be at least ${min}, got: ${parsed}`);
  }
  return parsed;
}

/**
 * Application configuration loaded from environment variables.
 * All sensitive values are sourced from env — never hardcoded.
 */
export const config = {
  /** Server port */
  port: parseIntEnv(process.env.PORT, 3000, 'PORT', 1),

  /** API key for management endpoints — REQUIRED */
  apiKey: process.env.WEBHOOK_PROXY_API_KEY || '',

  /** The OpenClaw hooks token to inject — REQUIRED.
   * This is the value of hooks.token from your OpenClaw config.
   * Injected as the x-openclaw-token header (or Authorization: Bearer, configurable). */
  openClawToken: process.env.OPENCLAW_HOOKS_TOKEN || '',

  /** How to inject the OpenClaw token into forwarded requests.
   * "header" -> x-openclaw-token: <token> (default, recommended)
   * "bearer" -> Authorization: Bearer <token> */
  openClawAuthMode: (process.env.OPENCLAW_AUTH_MODE || 'header') as 'header' | 'bearer',

  /** Base URL for forwarding webhooks to OpenClaw — REQUIRED.
   * The proxy appends /hooks/{targetPath} to this URL.
   * Example: http://openclaw.railway.internal:18789 */
  forwardBaseUrl: (process.env.FORWARD_BASE_URL || '').replace(/\/+$/, ''),

  /** Path to the persistent routes JSON file */
  routesFilePath: process.env.ROUTES_FILE_PATH || path.resolve(process.cwd(), 'data', 'routes.json'),

  /** Rate limit: max requests per window per IP for webhook endpoints */
  rateLimitWebhookMax: parseIntEnv(process.env.RATE_LIMIT_WEBHOOK_MAX, 100, 'RATE_LIMIT_WEBHOOK_MAX', 1),

  /** Rate limit: window in minutes for webhook endpoints */
  rateLimitWebhookWindowMinutes: parseIntEnv(process.env.RATE_LIMIT_WEBHOOK_WINDOW_MINUTES, 1, 'RATE_LIMIT_WEBHOOK_WINDOW_MINUTES', 1),

  /** Rate limit: max requests per window per IP for management API */
  rateLimitApiMax: parseIntEnv(process.env.RATE_LIMIT_API_MAX, 30, 'RATE_LIMIT_API_MAX', 1),

  /** Rate limit: window in minutes for management API */
  rateLimitApiWindowMinutes: parseIntEnv(process.env.RATE_LIMIT_API_WINDOW_MINUTES, 1, 'RATE_LIMIT_API_WINDOW_MINUTES', 1),

  /** Max request body size */
  maxBodySize: process.env.MAX_BODY_SIZE || '5mb',

  /** Node environment */
  nodeEnv: process.env.NODE_ENV || 'production',

  /** Log level: debug | info | warn | error */
  logLevel: parseLogLevel(process.env.LOG_LEVEL),

  /** Request timeout for proxied requests in ms */
  proxyTimeoutMs: parseIntEnv(process.env.PROXY_TIMEOUT_MS, 30000, 'PROXY_TIMEOUT_MS', 1000),

  /** Optional: restrict management API to specific hosts/IPs.
   * Comma-separated list of IPs, CIDR ranges, or hostnames.
   * If not set, all hosts are allowed. */
  allowedManagementHosts: process.env.ALLOWED_MANAGEMENT_HOSTS
    ? process.env.ALLOWED_MANAGEMENT_HOSTS.split(',').map((h) => h.trim()).filter(Boolean)
    : null,

  /** DNS resolution order for outbound connections.
   * "ipv4first" -> Prefer IPv4 addresses (default, recommended for container environments)
   * "verbatim"  -> Use OS-default order (may prefer IPv6)
   * Node.js 22's fetch (undici) uses Happy Eyeballs (autoSelectFamily) which can hang
   * on dual-stack internal networks when one address family is unreachable but doesn't
   * refuse connections. Setting "ipv4first" avoids this issue. */
  dnsResultOrder: (process.env.DNS_RESULT_ORDER || 'ipv4first') as 'ipv4first' | 'verbatim',

  /** @deprecated No longer used — SSRF validation removed in favor of FORWARD_BASE_URL.
   * Kept for backwards compatibility with existing env configs. */
  allowedInternalTargets: process.env.ALLOWED_INTERNAL_TARGETS
    ? process.env.ALLOWED_INTERNAL_TARGETS.split(',').map((h) => h.trim().toLowerCase()).filter(Boolean)
    : [],
};

/**
 * Validates that all required configuration is present and correct.
 * @throws {Error} if required config is missing or invalid
 */
export function validateConfig(): void {
  const errors: string[] = [];

  if (!config.apiKey) {
    errors.push('WEBHOOK_PROXY_API_KEY is required');
  }
  if (config.apiKey && config.apiKey.length < 32) {
    errors.push('WEBHOOK_PROXY_API_KEY must be at least 32 characters');
  }
  if (!config.openClawToken) {
    errors.push('OPENCLAW_HOOKS_TOKEN is required (the hooks.token from your OpenClaw config)');
  }
  if (!config.forwardBaseUrl) {
    errors.push('FORWARD_BASE_URL is required (e.g., http://openclaw.railway.internal:18789)');
  } else {
    try {
      const parsed = new URL(config.forwardBaseUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        errors.push('FORWARD_BASE_URL must use HTTP or HTTPS protocol');
      }
    } catch {
      errors.push('FORWARD_BASE_URL must be a valid URL');
    }
  }
  if (!['header', 'bearer'].includes(config.openClawAuthMode)) {
    errors.push('OPENCLAW_AUTH_MODE must be "header" or "bearer"');
  }
  if (!['ipv4first', 'verbatim'].includes(config.dnsResultOrder)) {
    errors.push('DNS_RESULT_ORDER must be "ipv4first" or "verbatim"');
  }

  if (errors.length > 0) {
    throw new Error(`Configuration errors:\n  - ${errors.join('\n  - ')}`);
  }
}
