# API Reference

## Authentication

All management API endpoints (`/api/*`) require a Bearer token in the `Authorization` header:

```
Authorization: Bearer <WEBHOOK_PROXY_API_KEY>
```

The API key must be at least 32 characters. Authentication uses SHA-256 hashing with `crypto.timingSafeEqual` to prevent both timing attacks and key-length oracle attacks (`src/middleware/auth.ts:26-30`).

Webhook endpoints (`/webhooks/*`) do not require authentication from the caller -- they are public-facing. HMAC signature verification is configured per-route.

## Rate Limiting

Both endpoint groups have independent rate limiters (`src/middleware/rateLimiter.ts`):

| Endpoint Group | Default Max | Default Window | Env Vars |
|---|---|---|---|
| Webhook (`/webhooks/*`) | 100 req/IP | 1 minute | `RATE_LIMIT_WEBHOOK_MAX`, `RATE_LIMIT_WEBHOOK_WINDOW_MINUTES` |
| Management (`/api/*`) | 30 req/IP | 1 minute | `RATE_LIMIT_API_MAX`, `RATE_LIMIT_API_WINDOW_MINUTES` |

Standard rate limit headers are included in responses (`RateLimit-*`). Legacy `X-RateLimit-*` headers are disabled.

When rate-limited, the response is:
```json
{ "error": "Too many webhook requests. Please retry later." }
```
or
```json
{ "error": "Too many API requests. Please retry later." }
```

## Error Response Format

All error responses follow a consistent structure:

```json
{ "error": "Human-readable error message" }
```

Validation errors include a `details` array:

```json
{
  "error": "Validation failed",
  "details": [
    "name is required and must be a non-empty string",
    "targetPath must be a non-empty string"
  ]
}
```

### Status Codes

| Code | Meaning |
|---|---|
| `200` | Success (GET, PUT) |
| `201` | Created (POST) |
| `204` | Deleted (DELETE) |
| `400` | Validation error (bad input) |
| `401` | Missing/invalid auth (management) or HMAC verification failed (webhook) |
| `403` | Invalid API key or host not in allowlist |
| `404` | Route not found (or inactive, indistinguishable by design) |
| `405` | HTTP method not allowed for this webhook route |
| `409` | Path conflict (route with this path already exists) |
| `414` | Webhook path too long (>256 chars) |
| `429` | Rate limited |
| `500` | Internal server error |
| `502` | Bad gateway (upstream unreachable, redirect attempted, response too large) |
| `504` | Gateway timeout (upstream did not respond within `PROXY_TIMEOUT_MS`) |

---

## Health Check

### `GET /health`

Unauthenticated. Used by Railway health checks.

**Response** `200`:
```json
{ "status": "ok" }
```

---

## Webhook Endpoint

### `POST /webhooks/:path` (also GET, PUT, PATCH, DELETE)

Receives a webhook from an external platform and forwards it to OpenClaw.

**Path parameter**: The route's `path` field (case-insensitive, matched via `routeStore.getByPath()`).

**Flow** (see `src/routes/webhook.ts:19-76`):
1. Look up route by path (O(1) via path index)
2. Verify route is active (inactive routes return 404, indistinguishable from non-existent)
3. Check HTTP method is in `route.methods`
4. Verify HMAC signature if `route.hmacSecret` is set
5. Forward to `{FORWARD_BASE_URL}/hooks/{route.targetPath}` with token injection
6. Return upstream response (status, body, select headers: `content-type`, `x-request-id`)

**Example**:
```bash
curl -X POST https://your-proxy.railway.app/webhooks/linear \
  -H "Content-Type: application/json" \
  -H "X-Linear-Signature: <hmac-hex>" \
  -d '{"action":"create","data":{"id":"LIN-123"}}'
```

---

## Management API

All endpoints below are prefixed with `/api` and require Bearer token authentication.

### List Routes

#### `GET /api/routes`

Returns all configured webhook routes. Secrets are redacted.

**Response** `200`:
```json
{
  "count": 2,
  "routes": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "Linear Webhook",
      "description": "Linear issue events",
      "path": "linear",
      "targetPath": "linear",
      "methods": ["POST"],
      "active": true,
      "createdAt": "2026-03-07T06:00:00.000Z",
      "updatedAt": "2026-03-07T06:00:00.000Z",
      "hmacSecretSet": true,
      "hmacHeader": "x-linear-signature",
      "hmacAlgorithm": "sha256",
      "hmacEncoding": "hex",
      "hmacPrefix": "",
      "hmacPayloadMode": "raw"
    }
  ]
}
```

Note: `hmacSecret` is replaced by `hmacSecretSet: boolean` in all responses (`src/routes/management.ts:13-16`).

---

### Get Route

#### `GET /api/routes/:id`

**Path parameter**: Route UUID (must be valid UUID v4 format).

**Response** `200`: Single route object (same shape as in list, with `hmacSecretSet`).

**Response** `400`:
```json
{ "error": "Invalid route ID format (expected UUID)" }
```

**Response** `404`:
```json
{ "error": "Route not found" }
```

---

### Create Route

#### `POST /api/routes`

**Request body**:

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `name` | `string` | Yes | -- | 1-128 chars, no control chars |
| `path` | `string` | Yes | -- | 1-128 chars, alphanumeric + `-_/` only |
| `targetPath` | `string` | Yes | -- | 1-512 chars, alphanumeric + `-_/`, no `..` |
| `description` | `string` | No | `""` | Max 512 chars, no control chars |
| `methods` | `string[]` | No | `["POST"]` | Max 5 entries; allowed: GET, POST, PUT, PATCH, DELETE |
| `hmacSecret` | `string \| null` | No | `null` | 1-512 chars if set, no control chars. `null` disables verification. |
| `hmacHeader` | `string` | No | `"x-hub-signature-256"` | 1-128 chars, alphanumeric + hyphens. Must not be a reserved header. |
| `hmacAlgorithm` | `string` | No | `"sha256"` | `"sha256"` or `"sha1"` |
| `hmacEncoding` | `string` | No | `"hex"` | `"hex"` or `"base64"` |
| `hmacPrefix` | `string` | No | `"sha256="` | Max 64 chars. Only used in `raw` mode. |
| `hmacPayloadMode` | `string` | No | `"raw"` | `"raw"`, `"stripe"`, `"slack"`, `"svix"`, `"elevenlabs"` |

Reserved headers that cannot be used as `hmacHeader` (see `src/middleware/validation.ts:31-44`):
`host`, `content-length`, `content-type`, `transfer-encoding`, `connection`, `upgrade`, `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `te`, `trailer`.

Mode-algorithm-encoding compatibility is enforced:
- `stripe`, `slack`, `elevenlabs` modes require `sha256` + `hex`
- `svix` mode requires `sha256` + `base64`

**Response** `201`: Created route object (with `hmacSecretSet`).

**Response** `409`:
```json
{ "error": "A route with this path already exists" }
```

**Example**:
```bash
curl -X POST https://your-proxy.railway.app/api/routes \
  -H "Authorization: Bearer <api-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Stripe Webhook",
    "path": "stripe-events",
    "targetPath": "stripe-events",
    "hmacSecret": "whsec_...",
    "hmacHeader": "stripe-signature",
    "hmacPayloadMode": "stripe"
  }'
```

---

### Update Route

#### `PUT /api/routes/:id`

All fields are optional. At least one field must be provided.

**Additional field** (not available on create):

| Field | Type | Required | Description |
|---|---|---|---|
| `active` | `boolean` | No | Enable or disable the route |

Setting `hmacSecret` to `null` explicitly disables HMAC verification. Omitting it leaves the current value unchanged.

**Response** `200`: Updated route object.

**Response** `404`:
```json
{ "error": "Route not found" }
```

**Response** `409`:
```json
{ "error": "A route with this path already exists" }
```

---

### Delete Route

#### `DELETE /api/routes/:id`

**Response** `204`: No content (success).

**Response** `404`:
```json
{ "error": "Route not found" }
```

---

## Forwarded Headers

Only these headers are forwarded from incoming webhooks to the upstream target (`src/services/proxy.ts:25-53`):

`content-type`, `accept`, `accept-encoding`, `accept-language`, `user-agent`, `x-request-id`, `x-correlation-id`, `x-webhook-id`, `x-webhook-timestamp`, `x-signature`, `x-hub-signature`, `x-hub-signature-256`, `x-linear-signature`, `x-linear-event`, `x-github-event`, `x-github-delivery`, `x-gitlab-event`, `x-gitlab-token`, `stripe-signature`, `x-stripe-signature`, `x-twilio-signature`, `x-slack-signature`, `x-slack-request-timestamp`, `x-elevenlabs-signature`, `webhook-id`, `webhook-timestamp`, `webhook-signature`.

The proxy also injects the authentication header based on `OPENCLAW_AUTH_MODE`:
- `header` (default): `x-openclaw-token: <token>`
- `bearer`: `Authorization: Bearer <token>`

## Cross-References

- HMAC field details and provider setup: [HMAC.md](./HMAC.md)
- Environment variables: [DEPLOYMENT.md](./DEPLOYMENT.md)
- Architecture: [ARCHITECTURE.md](./ARCHITECTURE.md)
