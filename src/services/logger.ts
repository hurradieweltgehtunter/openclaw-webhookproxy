/**
 * Structured logging service for the webhook proxy.
 *
 * Zero-dependency logger that outputs structured JSON in production
 * and human-readable formatted text in development.
 *
 * @example
 * ```ts
 * import { createLogger } from '../services/logger';
 * const logger = createLogger('Webhook');
 * logger.info('Forwarded request', { route: 'linear', status: 200 });
 * ```
 *
 * Production JSON output:
 * ```json
 * {"timestamp":"2026-03-07T19:30:00.000Z","level":"info","component":"Webhook","message":"Forwarded request","route":"linear","status":200}
 * ```
 *
 * Development output:
 * ```
 * 2026-03-07T19:30:00.000Z [INFO] [Webhook] Forwarded request route=linear status=200
 * ```
 */

/** Supported log levels ordered by severity. */
export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

/** Numeric priority for each log level (higher = more severe). */
const LOG_LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3,
};

/** Set of valid log level strings for runtime validation. */
const VALID_LOG_LEVELS = new Set<string>(['debug', 'info', 'warn', 'error']);

/**
 * Resolves the effective log level from the `LOG_LEVEL` environment variable.
 * Falls back to `'info'` if unset or invalid.
 *
 * @returns The validated log level
 */
function resolveLogLevel(): LogLevel {
  const raw = process.env.LOG_LEVEL?.toLowerCase().trim();
  if (raw && VALID_LOG_LEVELS.has(raw)) {
    return raw as LogLevel;
  }
  return 'info';
}

/** The global minimum log level threshold. */
let currentLogLevel: LogLevel = resolveLogLevel();

/**
 * Updates the global log level at runtime.
 * Primarily used during config initialization to apply the validated LOG_LEVEL.
 *
 * @param level - The new minimum log level
 */
export function setLogLevel(level: LogLevel): void {
  currentLogLevel = level;
}

/**
 * Returns the current global log level.
 */
export function getLogLevel(): LogLevel {
  return currentLogLevel;
}

/**
 * Determines whether the application is running in development mode.
 * Controls output format: human-readable (dev) vs. structured JSON (production).
 */
function isDevelopment(): boolean {
  return process.env.NODE_ENV === 'development';
}

/**
 * Formats a metadata value for human-readable (development) output.
 * Objects and arrays are JSON-serialized; primitives are coerced to string.
 *
 * @param value - The metadata value to format
 * @returns A string representation suitable for log output
 */
function formatMetadataValue(value: unknown): string {
  if (value === null || value === undefined) return String(value);
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/**
 * Structured logger interface scoped to a specific component.
 */
export interface Logger {
  /** Log at DEBUG level — verbose diagnostic information. */
  debug(message: string, metadata?: Record<string, unknown>): void;
  /** Log at INFO level — standard operational events. */
  info(message: string, metadata?: Record<string, unknown>): void;
  /** Log at WARN level — unexpected but recoverable situations. */
  warn(message: string, metadata?: Record<string, unknown>): void;
  /** Log at ERROR level — failures requiring attention. */
  error(message: string, metadata?: Record<string, unknown>): void;
}

/**
 * Writes a single log entry to the appropriate output stream.
 *
 * - Production: structured JSON on a single line
 * - Development: human-readable format with aligned fields
 *
 * WARN and ERROR levels write to stderr; DEBUG and INFO write to stdout.
 *
 * @param level - The severity level of the log entry
 * @param component - The component name (e.g., 'Webhook', 'RouteStore')
 * @param message - The log message
 * @param metadata - Optional key-value pairs with additional context
 */
function writeLog(level: LogLevel, component: string, message: string, metadata?: Record<string, unknown>): void {
  if (LOG_LEVEL_PRIORITY[level] < LOG_LEVEL_PRIORITY[currentLogLevel]) {
    return;
  }

  const timestamp = new Date().toISOString();
  const output = level === 'warn' || level === 'error' ? process.stderr : process.stdout;

  if (isDevelopment()) {
    const tag = level.toUpperCase().padEnd(5);
    let line = `${timestamp} [${tag}] [${component}] ${message}`;
    if (metadata) {
      const pairs = Object.entries(metadata)
        .map(([k, v]) => `${k}=${formatMetadataValue(v)}`)
        .join(' ');
      if (pairs.length > 0) {
        line += ` ${pairs}`;
      }
    }
    output.write(line + '\n');
  } else {
    const entry: Record<string, unknown> = {
      timestamp,
      level,
      component,
      message,
    };
    if (metadata) {
      for (const [key, value] of Object.entries(metadata)) {
        entry[key] = value;
      }
    }
    output.write(JSON.stringify(entry) + '\n');
  }
}

/**
 * Creates a structured logger scoped to a specific component.
 *
 * Each component in the application should create its own logger instance
 * to provide consistent, filterable log output.
 *
 * @param component - The component name (e.g., 'Server', 'Webhook', 'Proxy')
 * @returns A Logger instance with debug/info/warn/error methods
 *
 * @example
 * ```ts
 * const logger = createLogger('Webhook');
 * logger.info('Request received', { method: 'POST', path: '/linear' });
 * logger.error('Forward failed', { error: 'Connection refused' });
 * ```
 */
export function createLogger(component: string): Logger {
  return {
    debug: (message, metadata) => writeLog('debug', component, message, metadata),
    info: (message, metadata) => writeLog('info', component, message, metadata),
    warn: (message, metadata) => writeLog('warn', component, message, metadata),
    error: (message, metadata) => writeLog('error', component, message, metadata),
  };
}
