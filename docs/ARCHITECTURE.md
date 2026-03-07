# Architecture

## Overview

The webhook proxy is a single-instance Node.js/Express 5 service that sits between external webhook providers (Linear, Stripe, GitHub, Slack, ElevenLabs, etc.) and an OpenClaw instance. Its sole purpose is to receive unauthenticated webhooks, optionally verify their HMAC signatures, inject the `x-openclaw-token` authentication header, and forward the request to OpenClaw over an internal network.

## High-Level Request Flow

### Webhook Request (`POST /webhooks/:path`)

```
External Platform (e.g., Linear)
    |
    | POST /webhooks/linear
    v
[Express body parsers with rawBody preservation]  -- src/index.ts:34-57
    |
    v
[webhookRateLimiter]  -- src/middleware/rateLimiter.ts:8-16
    |
    v
[Wildcard route handler]  -- src/routes/webhook.ts:19
    |  1. Extract path from URL params
    |  2. Look up route via routeStore.getByPath() -- O(1) path index
    |  3. Check route is active
    |  4. Verify HTTP method is allowed
    v
[HMAC signature verification (if configured)]  -- src/services/hmac.ts:312-354
    |  - Dispatches to mode-specific handler (raw/stripe/slack/svix/elevenlabs)
    |  - Constant-time comparison via crypto.timingSafeEqual
    |  - Dummy HMAC computed on failure paths to prevent timing leaks
    v
[forwardWebhook()]  -- src/services/proxy.ts:66-176
    |  1. Construct URL: {FORWARD_BASE_URL}/hooks/{targetPath}
    |  2. Filter headers through allowlist
    |  3. Inject x-openclaw-token (or Authorization: Bearer)
    |  4. Forward raw body bytes (preserves HMAC integrity)
    |  5. Return upstream response to caller
    v
OpenClaw ({FORWARD_BASE_URL}/hooks/{targetPath})
```

### Management API Request (`/api/routes/*`)

```
Client (OpenClaw, MCP server, curl)
    |
    | GET/POST/PUT/DELETE /api/routes[/:id]
    v
[hostAllowlistGuard]  -- src/middleware/hostAllowlist.ts:133
    |  Rejects if client IP not in ALLOWED_MANAGEMENT_HOSTS
    v
[noCache]  -- src/middleware/security.ts:26
    v
[apiRateLimiter]  -- src/middleware/rateLimiter.ts:22-29
    v
[apiKeyAuth]  -- src/middleware/auth.ts:10
    |  SHA-256 hash + timingSafeEqual (no length oracle)
    v
[validateCreateRoute / validateUpdateRoute]  -- src/middleware/validation.ts:369,435
    |  Input validation, sanitization, prototype pollution prevention
    v
[Route handler]  -- src/routes/management.ts
    |  CRUD via routeStore singleton
    |  Secrets redacted in responses (hmacSecretSet: boolean)
    v
[routeStore]  -- src/services/routeStore.ts
    |  In-memory Map + pathIndex Map
    |  Atomic file writes with rollback on failure
    v
JSON file on disk (data/routes.json)
```

## URL Construction

The forwarding URL is constructed deterministically:

```
{FORWARD_BASE_URL}/hooks/{route.targetPath}
```

- `FORWARD_BASE_URL` is operator-controlled via environment variable (e.g., `http://openclaw.railway.internal:18789`)
- `targetPath` is the route's configured target path (e.g., `callflows/call-completed`)
- The `/hooks/` segment is fixed, matching OpenClaw's webhook endpoint convention
- Routes only specify a path segment, never a full URL -- this eliminates SSRF by design

See `src/services/proxy.ts:68`.

## Component Diagram

```
src/
  index.ts              -- Entry point: config validation, Express app setup, body parsers,
  |                        route mounting, graceful shutdown
  config.ts             -- Environment variable loading and validation
  errors.ts             -- Custom error classes (RouteNotFoundError, RouteConflictError)
  types.ts              -- TypeScript interfaces (WebhookRoute, CreateRoutePayload, etc.)
  |
  routes/
    webhook.ts          -- Wildcard webhook handler: path lookup, method check, HMAC, forward
    management.ts       -- CRUD REST API for routes: list, get, create, update, delete
  |
  services/
    proxy.ts            -- HTTP forwarding: header allowlist, token injection, timeout, raw body
    routeStore.ts       -- Persistent route store: in-memory Maps, atomic JSON file I/O, mutex
    hmac.ts             -- HMAC verification: 5 payload modes, timing-safe comparison, replay protection
  |
  middleware/
    auth.ts             -- Bearer token auth with SHA-256 hashed constant-time comparison
    validation.ts       -- Input validation for create/update: lengths, formats, HMAC fields, sanitization
    rateLimiter.ts      -- express-rate-limit instances for webhook and API endpoints
    hostAllowlist.ts    -- IP/CIDR/hostname allowlist for management API access
    security.ts         -- Helmet security headers, noCache middleware

mcp-server/
  src/index.ts          -- MCP server: 5 tools (list/get/create/update/delete routes) via stdio
```

## Data Model

The core data structure is `WebhookRoute` (defined in `src/types.ts:22-53`):

| Field | Type | Description |
|---|---|---|
| `id` | `string` (UUID v4) | Unique identifier |
| `name` | `string` | Human-readable name |
| `description` | `string` | What this route does |
| `path` | `string` | Incoming path segment (lowercased, normalized) |
| `targetPath` | `string` | Appended to `FORWARD_BASE_URL/hooks/` (case-preserved) |
| `methods` | `string[]` | Allowed HTTP methods (uppercased) |
| `active` | `boolean` | Whether the route accepts traffic |
| `createdAt` | `string` (ISO 8601) | Creation timestamp |
| `updatedAt` | `string` (ISO 8601) | Last modification timestamp |
| `hmacSecret` | `string \| null` | Shared secret for signature verification |
| `hmacHeader` | `string` | Header containing the signature (lowercased) |
| `hmacAlgorithm` | `'sha256' \| 'sha1'` | Hash algorithm |
| `hmacEncoding` | `'hex' \| 'base64'` | Signature encoding |
| `hmacPrefix` | `string` | Prefix to strip from header value |
| `hmacPayloadMode` | `'raw' \| 'stripe' \| 'slack' \| 'svix' \| 'elevenlabs'` | How signed payload is constructed |

Routes are persisted as `RoutesFile` (`src/types.ts:105-108`): `{ version: 1, routes: [...] }`.

## Key Design Decisions

### Single-Instance Architecture
The `RouteStore` uses an in-memory `Map` with a secondary path index (`pathIndex`) for O(1) webhook path lookups. A file-based write mutex serializes disk writes. This design is explicitly single-instance -- multiple instances sharing the same file will cause last-write-wins data loss (`src/services/routeStore.ts:22-23`).

**Trade-off**: Simplicity and zero external dependencies (no Redis/Postgres) at the cost of no horizontal scaling. Acceptable for a webhook proxy with low management API traffic.

### File-Based Persistence
Routes are stored in a JSON file (`data/routes.json`) rather than a database. Writes use atomic rename (`write to .tmp, then rename`) with EXDEV fallback for cross-device mounts (`src/services/routeStore.ts:340-362`). Corrupted files are backed up (max 5) before being overwritten.

**Trade-off**: No external database dependency, works with Railway volume mounts, but limited to single-instance.

### Raw Body Preservation
Express body parsers are configured with `verify` callbacks that store the original raw bytes on `req.rawBody` (`src/index.ts:36-39`). This is critical because HMAC signatures are computed over the exact bytes the provider sent -- JSON re-serialization would break signatures.

### Header Allowlist (Not Denylist)
The proxy forwards only explicitly allowlisted headers (`src/services/proxy.ts:25-53`) rather than blocking specific ones. This prevents accidental leakage of `Authorization`, `Cookie`, or other sensitive headers if new headers are added.

### SSRF-Safe by Design
Routes specify only a `targetPath`, not a full URL. The forwarding base URL is operator-controlled via `FORWARD_BASE_URL`. Redirects are disabled (`redirect: 'error'` at `src/services/proxy.ts:123`). Target path validation blocks traversal sequences (`src/middleware/validation.ts:253-256`).

### Timing-Leak Resistance
HMAC verification always computes the HMAC even when the signature header is missing or malformed (`src/services/hmac.ts:366-371`). This prevents attackers from distinguishing "no HMAC configured" from "HMAC configured but header missing" via response timing.

### Transactional State Management
All mutating operations (create/update/delete) optimistically update in-memory state, then write to disk. If the disk write fails, in-memory state is rolled back to the previous snapshot (`src/services/routeStore.ts:112-119`, `171-182`, `199-210`).

### Secret Redaction
API responses never return `hmacSecret`. Instead, they include `hmacSecretSet: boolean` (`src/routes/management.ts:13-16`).

## Middleware Stack Order

The middleware execution order is significant:

1. **Security headers** (Helmet) -- all routes (`src/index.ts:29`)
2. **Body parsers** (JSON, URL-encoded, text, raw) -- all routes (`src/index.ts:34-57`)
3. **For `/webhooks/*`**: webhookRateLimiter -> wildcard handler -> HMAC -> proxy
4. **For `/api/*`**: hostAllowlistGuard -> noCache -> apiRateLimiter -> apiKeyAuth -> validation -> handler

## Cross-References

- HMAC verification details: [HMAC.md](./HMAC.md)
- Full API reference: [API.md](./API.md)
- Environment variables: [DEPLOYMENT.md](./DEPLOYMENT.md)
- MCP server: [MCP.md](./MCP.md)
- Adding new middleware or payload modes: [DEVELOPMENT.md](./DEVELOPMENT.md)
