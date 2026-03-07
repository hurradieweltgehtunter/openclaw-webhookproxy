/** Supported HMAC hash algorithms */
export type HmacAlgorithm = 'sha256' | 'sha1';

/** Supported HMAC signature encodings */
export type HmacEncoding = 'hex' | 'base64';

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
  /** HMAC shared secret for webhook signature verification. Null = no verification. */
  hmacSecret: string | null;
  /** Request header containing the HMAC signature (lowercase) */
  hmacHeader: string;
  /** HMAC hash algorithm */
  hmacAlgorithm: HmacAlgorithm;
  /** Signature encoding (hex or base64) */
  hmacEncoding: HmacEncoding;
  /** Prefix to strip from the header value before comparison (e.g., "sha256=", "v0=", "") */
  hmacPrefix: string;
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
  /** HMAC shared secret. If provided, incoming webhooks must include a valid signature. */
  hmacSecret?: string | null;
  /** Request header containing the signature (default: "x-hub-signature-256") */
  hmacHeader?: string;
  /** Hash algorithm (default: "sha256") */
  hmacAlgorithm?: HmacAlgorithm;
  /** Signature encoding (default: "hex") */
  hmacEncoding?: HmacEncoding;
  /** Prefix to strip before comparison (default: "sha256=") */
  hmacPrefix?: string;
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
  /** HMAC shared secret. Set to null to disable HMAC verification. */
  hmacSecret?: string | null;
  /** Request header containing the signature */
  hmacHeader?: string;
  /** Hash algorithm */
  hmacAlgorithm?: HmacAlgorithm;
  /** Signature encoding */
  hmacEncoding?: HmacEncoding;
  /** Prefix to strip before comparison */
  hmacPrefix?: string;
}

/**
 * Persisted routes file structure.
 */
export interface RoutesFile {
  version: number;
  routes: WebhookRoute[];
}
