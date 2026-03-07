import fs from 'fs/promises';
import fsSync from 'fs';
import path from 'path';
import { v4 as uuidv4 } from 'uuid';
import { config } from '../config';
import { createLogger } from './logger';
import { RouteNotFoundError, RouteConflictError } from '../errors';
import type { WebhookRoute, CreateRoutePayload, UpdateRoutePayload, RoutesFile } from '../types';

const logger = createLogger('RouteStore');

const ROUTES_FILE_VERSION = 1;

/** Valid values for HMAC fields — used to sanitize routes loaded from disk */
const VALID_HMAC_ALGORITHMS = new Set(['sha256', 'sha1']);
const VALID_HMAC_ENCODINGS = new Set(['hex', 'base64']);
const VALID_HMAC_PAYLOAD_MODES = new Set(['raw', 'stripe', 'slack', 'svix', 'elevenlabs']);

/**
 * Persistent route store backed by a JSON file.
 * Designed for Railway volume mounts so routes survive deployments.
 *
 * Uses an async write mutex to prevent concurrent file corruption.
 * Note: This is designed for single-instance deployment. Multiple instances
 * sharing the same file will cause data loss via last-write-wins.
 */
class RouteStore {
  private routes: Map<string, WebhookRoute> = new Map();
  /** Secondary index for O(1) path lookups in the hot webhook path */
  private pathIndex: Map<string, WebhookRoute> = new Map();
  private filePath: string;
  /** Mutex to serialize write operations — chain never rejects */
  private writeLock: Promise<void> = Promise.resolve();

  constructor() {
    this.filePath = config.routesFilePath;
  }

  /**
   * Initializes the store by loading routes from disk.
   * Creates the file and parent directories if they don't exist.
   */
  public async initialize(): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true });

    try {
      await fs.access(this.filePath);
      await this.loadFromDisk();
    } catch {
      // File doesn't exist — create it
      await this.saveToDisk();
    }

    logger.info('Routes loaded from disk', { count: this.routes.size, filePath: this.filePath });
  }

  /**
   * Returns all routes.
   */
  public getAll(): WebhookRoute[] {
    return Array.from(this.routes.values());
  }

  /**
   * Returns a route by ID.
   */
  public getById(id: string): WebhookRoute | undefined {
    return this.routes.get(id);
  }

  /**
   * Returns an active route by its path segment. O(1) via path index.
   */
  public getByPath(routePath: string): WebhookRoute | undefined {
    const route = this.pathIndex.get(routePath);
    return route?.active ? route : undefined;
  }

  /**
   * Creates a new route and persists it.
   * In-memory state is only mutated after successful disk write.
   * @throws {RouteConflictError} if a route with the same path already exists
   */
  public async create(payload: CreateRoutePayload): Promise<WebhookRoute> {
    const normalizedPath = this.normalizePath(payload.path);

    if (this.pathIndex.has(normalizedPath)) {
      throw new RouteConflictError(normalizedPath);
    }

    const now = new Date().toISOString();
    const route: WebhookRoute = {
      id: uuidv4(),
      name: payload.name,
      description: payload.description || '',
      path: normalizedPath,
      targetPath: this.normalizeTargetPath(payload.targetPath),
      methods: (payload.methods || ['POST']).map((m) => m.toUpperCase()),
      active: true,
      createdAt: now,
      updatedAt: now,
      hmacSecret: payload.hmacSecret ?? null,
      hmacHeader: (payload.hmacHeader || 'x-hub-signature-256').toLowerCase(),
      hmacAlgorithm: payload.hmacAlgorithm || 'sha256',
      hmacEncoding: payload.hmacEncoding || 'hex',
      hmacPrefix: payload.hmacPrefix ?? 'sha256=',
      hmacPayloadMode: payload.hmacPayloadMode || 'raw',
    };

    // Optimistically add to in-memory state for disk serialization
    this.routes.set(route.id, route);
    this.pathIndex.set(route.path, route);

    try {
      await this.saveToDisk();
    } catch (err) {
      // Rollback in-memory state on disk write failure
      this.routes.delete(route.id);
      this.pathIndex.delete(route.path);
      throw err;
    }

    logger.info('Created route', { routeId: route.id, routeName: route.name });
    return route;
  }

  /**
   * Updates an existing route and persists it.
   * In-memory state is only committed after successful disk write.
   * @throws {RouteNotFoundError} if route not found
   * @throws {RouteConflictError} if path conflict
   */
  public async update(id: string, payload: UpdateRoutePayload): Promise<WebhookRoute> {
    const route = this.routes.get(id);
    if (!route) {
      throw new RouteNotFoundError(id);
    }

    // Snapshot previous state for rollback
    const snapshot = { ...route };
    const oldPath = route.path;

    if (payload.path !== undefined) {
      const normalizedPath = this.normalizePath(payload.path);
      const conflict = this.pathIndex.get(normalizedPath);
      if (conflict && conflict.id !== id) {
        throw new RouteConflictError(normalizedPath);
      }
      this.pathIndex.delete(route.path);
      route.path = normalizedPath;
      this.pathIndex.set(route.path, route);
    }

    if (payload.name !== undefined) route.name = payload.name;
    if (payload.description !== undefined) route.description = payload.description;
    if (payload.targetPath !== undefined) route.targetPath = this.normalizeTargetPath(payload.targetPath);
    if (payload.methods !== undefined) route.methods = payload.methods.map((m) => m.toUpperCase());
    if (payload.active !== undefined) route.active = payload.active;
    // hmacSecret: explicit null clears the secret, undefined leaves unchanged
    if (payload.hmacSecret !== undefined) {
      const action = payload.hmacSecret ? 'set' : 'cleared';
      logger.info('HMAC secret updated', { routeId: route.id, routeName: route.name, action });
      route.hmacSecret = payload.hmacSecret;
    }
    if (payload.hmacHeader !== undefined) route.hmacHeader = payload.hmacHeader.toLowerCase();
    if (payload.hmacAlgorithm !== undefined) route.hmacAlgorithm = payload.hmacAlgorithm;
    if (payload.hmacEncoding !== undefined) route.hmacEncoding = payload.hmacEncoding;
    if (payload.hmacPrefix !== undefined) route.hmacPrefix = payload.hmacPrefix;
    if (payload.hmacPayloadMode !== undefined) route.hmacPayloadMode = payload.hmacPayloadMode;

    route.updatedAt = new Date().toISOString();

    try {
      await this.saveToDisk();
    } catch (err) {
      // Rollback: restore previous state
      Object.assign(route, snapshot);
      this.pathIndex.delete(route.path);
      if (oldPath !== route.path) {
        this.pathIndex.delete(oldPath);
      }
      this.pathIndex.set(route.path, route);
      throw err;
    }

    logger.info('Updated route', { routeId: route.id, routeName: route.name });
    return route;
  }

  /**
   * Deletes a route and persists the change.
   * In-memory state is only committed after successful disk write.
   * @throws {RouteNotFoundError} if route not found
   */
  public async delete(id: string): Promise<void> {
    const route = this.routes.get(id);
    if (!route) {
      throw new RouteNotFoundError(id);
    }

    // Remove from in-memory state
    this.routes.delete(id);
    this.pathIndex.delete(route.path);

    try {
      await this.saveToDisk();
    } catch (err) {
      // Rollback: restore route
      this.routes.set(id, route);
      this.pathIndex.set(route.path, route);
      throw err;
    }

    logger.info('Deleted route', { routeId: route.id, routeName: route.name });
  }

  /**
   * Normalizes a path segment: lowercase, trim, strip leading/trailing slashes.
   */
  private normalizePath(p: string): string {
    return p.trim().toLowerCase().replace(/^\/+|\/+$/g, '');
  }

  /**
   * Normalizes a target path: trim, strip leading/trailing slashes.
   * Unlike route paths, target paths are NOT lowercased (case may matter for OpenClaw routing).
   */
  private normalizeTargetPath(p: string): string {
    return p.trim().replace(/^\/+|\/+$/g, '');
  }

  /**
   * Loads routes from the JSON file on disk.
   */
  private async loadFromDisk(): Promise<void> {
    try {
      const raw = await fs.readFile(this.filePath, 'utf-8');
      const data: RoutesFile = JSON.parse(raw);

      if (data.version !== ROUTES_FILE_VERSION) {
        logger.warn('Routes file version mismatch', { expected: ROUTES_FILE_VERSION, got: data.version });
      }

      this.routes.clear();
      this.pathIndex.clear();
      for (const route of data.routes) {
        // Migrate legacy targetUrl to targetPath
        const legacy = route as unknown as Record<string, unknown>;
        if (legacy.targetUrl && !route.targetPath) {
          try {
            const url = new URL(legacy.targetUrl as string);
            // Strip /hooks/ prefix if present (OpenClaw convention)
            route.targetPath = url.pathname.replace(/^\/hooks\//, '').replace(/^\//, '');
            logger.info('Migrated route targetUrl to targetPath', { routeName: route.name, targetPath: route.targetPath });
          } catch {
            route.targetPath = '';
            logger.warn('Failed to migrate targetUrl, set targetPath to empty', { routeId: route.id, routeName: route.name });
          }
          delete legacy.targetUrl;
        }

        // Backfill HMAC defaults for routes saved before HMAC support was added
        if (route.hmacSecret === undefined) route.hmacSecret = null;
        if (!route.hmacHeader) route.hmacHeader = 'x-hub-signature-256';
        if (route.hmacPrefix === undefined) route.hmacPrefix = 'sha256=';

        // Validate and coerce HMAC enum fields — reject invalid values from corrupted/tampered files
        if (!route.hmacAlgorithm || !VALID_HMAC_ALGORITHMS.has(route.hmacAlgorithm)) {
          if (route.hmacAlgorithm) {
            logger.warn('Invalid hmacAlgorithm, resetting to sha256', { routeId: route.id, routeName: route.name, invalid: route.hmacAlgorithm });
          }
          route.hmacAlgorithm = 'sha256';
        }
        if (!route.hmacEncoding || !VALID_HMAC_ENCODINGS.has(route.hmacEncoding)) {
          if (route.hmacEncoding) {
            logger.warn('Invalid hmacEncoding, resetting to hex', { routeId: route.id, routeName: route.name, invalid: route.hmacEncoding });
          }
          route.hmacEncoding = 'hex';
        }
        if (!route.hmacPayloadMode || !VALID_HMAC_PAYLOAD_MODES.has(route.hmacPayloadMode)) {
          if (route.hmacPayloadMode) {
            logger.warn('Invalid hmacPayloadMode, resetting to raw', { routeId: route.id, routeName: route.name, invalid: route.hmacPayloadMode });
          }
          route.hmacPayloadMode = 'raw';
        }

        this.routes.set(route.id, route);
        this.pathIndex.set(route.path, route);
      }
    } catch (err) {
      logger.error('Failed to load routes file', { error: err instanceof Error ? err.message : 'Unknown error' });
      // Backup corrupted file before overwriting (keep max 5 backups)
      try {
        await this.cleanupOldBackups();
        const backupPath = `${this.filePath}.corrupt.${Date.now()}`;
        await fs.copyFile(this.filePath, backupPath);
        logger.warn('Backed up corrupted routes file', { backupPath });
      } catch { /* ignore if backup fails */ }
      this.routes.clear();
      this.pathIndex.clear();
    }
  }

  /**
   * Removes old corrupt backup files, keeping only the 5 most recent.
   */
  private async cleanupOldBackups(): Promise<void> {
    try {
      const dir = path.dirname(this.filePath);
      const basename = path.basename(this.filePath);
      const files = await fs.readdir(dir);
      const backups = files
        .filter((f) => f.startsWith(`${basename}.corrupt.`))
        .sort()
        .reverse();

      // Keep at most 4 (the 5th will be the new one we're about to create)
      for (const old of backups.slice(4)) {
        await fs.unlink(path.join(dir, old)).catch(() => {});
      }
    } catch { /* ignore cleanup failures */ }
  }

  /**
   * Persists routes to the JSON file on disk.
   * Uses atomic write (write to temp, then rename) to prevent corruption.
   * Serialized via mutex to prevent concurrent write races.
   * Errors propagate to the caller while the mutex chain remains stable.
   */
  private saveToDisk(): Promise<void> {
    // Create a save promise that the caller awaits (may reject)
    const savePromise = this.writeLock.then(() => this.doSaveToDisk());
    // The mutex chain swallows errors so subsequent writes are not blocked
    this.writeLock = savePromise.catch(() => {});
    // Return the original promise so callers see failures
    return savePromise;
  }

  /**
   * Internal save implementation — called only through the write mutex.
   */
  private async doSaveToDisk(): Promise<void> {
    const data: RoutesFile = {
      version: ROUTES_FILE_VERSION,
      routes: Array.from(this.routes.values()),
    };

    const tmpPath = `${this.filePath}.tmp`;
    await fs.writeFile(tmpPath, JSON.stringify(data, null, 2), 'utf-8');

    try {
      await fs.rename(tmpPath, this.filePath);
    } catch (err: unknown) {
      // Handle cross-device rename (EXDEV) by falling back to copy+delete
      if (err instanceof Error && 'code' in err && (err as NodeJS.ErrnoException).code === 'EXDEV') {
        await fs.copyFile(tmpPath, this.filePath);
        await fs.unlink(tmpPath);
      } else {
        // Clean up temp file on failure
        try { await fs.unlink(tmpPath); } catch { /* ignore */ }
        throw err;
      }
    }
  }
}

/** Singleton route store instance */
export const routeStore = new RouteStore();
