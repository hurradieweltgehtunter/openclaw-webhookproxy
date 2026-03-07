/**
 * Webhook route definition.
 * Maps an incoming path to an OpenClaw target URL.
 */
export interface WebhookRoute {
  /** Unique route identifier (UUID) */
  id: string;
  /** Human-readable name for the route */
  name: string;
  /** Description of what this webhook route does */
  description: string;
  /** The incoming path segment (e.g., "linear-events") — used as /webhooks/:routeId */
  path: string;
  /** The full OpenClaw target URL to forward to */
  targetUrl: string;
  /** Allowed HTTP methods (defaults to ["POST"]) */
  methods: string[];
  /** Whether this route is active */
  active: boolean;
  /** ISO 8601 creation timestamp */
  createdAt: string;
  /** ISO 8601 last-updated timestamp */
  updatedAt: string;
}

/**
 * Payload for creating a new webhook route.
 */
export interface CreateRoutePayload {
  name: string;
  description?: string;
  path: string;
  targetUrl: string;
  methods?: string[];
}

/**
 * Payload for updating an existing webhook route.
 */
export interface UpdateRoutePayload {
  name?: string;
  description?: string;
  path?: string;
  targetUrl?: string;
  methods?: string[];
  active?: boolean;
}

/**
 * Persisted routes file structure.
 */
export interface RoutesFile {
  version: number;
  routes: WebhookRoute[];
}
