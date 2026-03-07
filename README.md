# OpenClaw Webhook Proxy

A secure, lightweight webhook proxy for [OpenClaw](https://openclaw.com). Receives webhooks from external platforms (Linear, 11Labs, Stripe, GitHub, etc.), injects the required `x-openclaw-token` authentication header, and forwards requests to OpenClaw.

Many webhook-sending platforms do not support custom headers. This proxy solves that problem by sitting between the platform and OpenClaw.

## Architecture

```
External Platform (Linear, 11Labs, etc.)
        |
        | POST /webhooks/linear
        v
+-------------------+
| Webhook Proxy     |
|  - Rate limiting  |
|  - Validation     |
|  - Header inject  |
+-------------------+
        |
        | POST /webhooks/linear + x-openclaw-token header
        v
+-------------------+
| OpenClaw          |
+-------------------+
```

## Quick Start

### Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `WEBHOOK_PROXY_API_KEY` | Yes | — | API key for management endpoints (min 32 chars). Generate with `openssl rand -hex 32` |
| `OPENCLAW_HOOKS_TOKEN` | Yes | — | Your OpenClaw `hooks.token` value, injected into forwarded requests |
| `OPENCLAW_AUTH_MODE` | No | `header` | How to inject token: `header` (x-openclaw-token) or `bearer` (Authorization: Bearer) |
| `PORT` | No | `3000` | Server port (Railway sets this automatically) |
| `ROUTES_FILE_PATH` | No | `./data/routes.json` | Path to persistent routes file |
| `RATE_LIMIT_WEBHOOK_MAX` | No | `100` | Max webhook requests per IP per window |
| `RATE_LIMIT_WEBHOOK_WINDOW_MINUTES` | No | `1` | Rate limit window for webhooks (minutes) |
| `RATE_LIMIT_API_MAX` | No | `30` | Max management API requests per IP per window |
| `RATE_LIMIT_API_WINDOW_MINUTES` | No | `1` | Rate limit window for API (minutes) |
| `MAX_BODY_SIZE` | No | `5mb` | Maximum request body size |
| `PROXY_TIMEOUT_MS` | No | `30000` | Upstream request timeout (ms) |
| `ALLOWED_MANAGEMENT_HOSTS` | No | — | Restrict management API to specific hosts. Comma-separated IPs, CIDR ranges, or hostnames (e.g., `10.0.0.5,192.168.1.0/24,openclaw.railway.internal`) |
| `ALLOWED_INTERNAL_TARGETS` | No | — | Internal hostnames allowed as `targetUrl` destinations. Bypasses HTTPS and private-domain SSRF checks. Comma-separated (e.g., `openclaw.railway.internal`) |

### Deploy on Railway

1. Create a new service from this repo
2. Add a **Volume** mounted at `/app/data` — this persists routes across deploys
3. Set environment variables: `WEBHOOK_PROXY_API_KEY` and `OPENCLAW_HOOKS_TOKEN`
4. Deploy

### Run with Docker

```bash
cp .env.example .env
# Fill in WEBHOOK_PROXY_API_KEY and OPENCLAW_HOOKS_TOKEN

make up
```

Other make targets: `make down`, `make logs`, `make clean`.

### Run Locally (without Docker)

```bash
cp .env.example .env
# Fill in WEBHOOK_PROXY_API_KEY and OPENCLAW_HOOKS_TOKEN

npm install
npm run build
npm start

# Or for development:
npm run dev
```

## API Reference

### Webhook Endpoint

**`POST /webhooks/:path`**

Receives webhook from external platform and forwards to configured OpenClaw target.

```bash
# Example: Linear sends a webhook to your proxy
POST https://your-proxy.railway.app/webhooks/linear
Content-Type: application/json

{"event": "issue.created", "data": {...}}
```

The proxy:
1. Looks up the route by path (`linear`)
2. Injects the `x-openclaw-token` header (or `Authorization: Bearer`, configurable)
3. Forwards the entire request (body + allowlisted headers) to the configured target URL
4. Returns the upstream response

### Management API

All management endpoints require `Authorization: Bearer <api-key>`.

#### List Routes

```bash
GET /api/routes
Authorization: Bearer <api-key>
```

#### Create Route

```bash
POST /api/routes
Authorization: Bearer <api-key>
Content-Type: application/json

{
  "name": "Linear Webhook",
  "path": "linear",
  "targetUrl": "https://your-openclaw.railway.app/webhooks/linear",
  "description": "Linear issue events",
  "methods": ["POST"]
}
```

| Field | Required | Default | Description |
|---|---|---|---|
| `name` | Yes | — | Human-readable name |
| `path` | Yes | — | URL path segment (alphanumeric, hyphens, underscores) |
| `targetUrl` | Yes | — | OpenClaw target URL (must be HTTPS unless host is in `ALLOWED_INTERNAL_TARGETS`) |
| `description` | No | `""` | Description |
| `methods` | No | `["POST"]` | Allowed HTTP methods |
| `hmacSecret` | No | `null` | HMAC shared secret for signature verification. `null` = no verification. |
| `hmacHeader` | No | `"x-hub-signature-256"` | Request header containing the signature (lowercase) |
| `hmacAlgorithm` | No | `"sha256"` | Hash algorithm (`sha256` or `sha1`) |
| `hmacEncoding` | No | `"hex"` | Signature encoding (`hex` or `base64`) |
| `hmacPrefix` | No | `"sha256="` | Prefix to strip before comparison (only used in `raw` mode) |
| `hmacPayloadMode` | No | `"raw"` | Payload construction mode (see HMAC section below) |

#### Get Route

```bash
GET /api/routes/:id
Authorization: Bearer <api-key>
```

#### Update Route

```bash
PUT /api/routes/:id
Authorization: Bearer <api-key>
Content-Type: application/json

{
  "description": "Updated description",
  "active": false
}
```

#### Delete Route

```bash
DELETE /api/routes/:id
Authorization: Bearer <api-key>
```

Returns `204 No Content` on success.

### Health Check

```bash
GET /health
```

Returns `{"status": "ok"}`. No authentication required (for Railway health checks).

## Route Persistence

Routes are stored in a JSON file at `ROUTES_FILE_PATH` (default: `./data/routes.json`). On Railway, mount a volume at `/app/data` to persist routes across deployments.

The routes file is written atomically (write to temp file, then rename) to prevent corruption.

Example `routes.json`:

```json
{
  "version": 1,
  "routes": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "Linear Webhook",
      "description": "Linear issue and project events",
      "path": "linear",
      "targetUrl": "https://openclaw.railway.app/webhooks/linear",
      "methods": ["POST"],
      "active": true,
      "createdAt": "2026-03-07T06:00:00.000Z",
      "updatedAt": "2026-03-07T06:00:00.000Z"
    }
  ]
}
```

## HMAC Webhook Signature Verification

Each route can optionally verify incoming webhook signatures via HMAC. Set `hmacSecret` to enable verification — requests with invalid or missing signatures are rejected with `401`.

### Payload Modes

Different webhook providers sign payloads differently. The `hmacPayloadMode` field controls how the signed payload is constructed:

| Mode | Provider | Header Format | Signed Payload | Encoding |
|---|---|---|---|---|
| `raw` | GitHub, Linear | `<prefix><signature>` | Raw body | `hex` |
| `stripe` | Stripe | `t=<ts>,v1=<hex>` | `{timestamp}.{body}` | `hex` |
| `elevenlabs` | ElevenLabs | `t=<ts>,v0=<hex>` | `{timestamp}.{body}` | `hex` |
| `slack` | Slack | `v0=<hex>` + separate timestamp header | `v0:{timestamp}:{body}` | `hex` |
| `svix` | Svix-powered providers | `v1,<base64>` + separate id/timestamp headers | `{msg_id}.{timestamp}.{body}` | `base64` |

### Provider Quick-Reference

**GitHub** (raw mode):
```json
{ "hmacSecret": "<secret>", "hmacHeader": "x-hub-signature-256", "hmacPrefix": "sha256=", "hmacPayloadMode": "raw" }
```

**Linear** (raw mode):
```json
{ "hmacSecret": "<secret>", "hmacHeader": "x-linear-signature", "hmacPrefix": "", "hmacPayloadMode": "raw" }
```

**Stripe**:
```json
{ "hmacSecret": "<whsec_...>", "hmacHeader": "stripe-signature", "hmacPayloadMode": "stripe" }
```

**ElevenLabs**:
```json
{ "hmacSecret": "<secret>", "hmacHeader": "elevenlabs-signature", "hmacPayloadMode": "elevenlabs" }
```

**Slack**:
```json
{ "hmacSecret": "<signing_secret>", "hmacHeader": "x-slack-signature", "hmacPayloadMode": "slack" }
```

### Security Properties

- **Constant-time comparison** via `crypto.timingSafeEqual` (prevents timing attacks)
- **Replay protection** for `stripe`, `elevenlabs`, `slack`, and `svix` modes (5-minute timestamp window)
- **Timing-leak resistance**: HMAC is always computed even when the header is missing/invalid
- **Secret redaction**: API responses never return the secret, only `hmacSecretSet: true/false`

## Security

### Implemented Security Measures

- **Rate limiting** per IP on both webhook and management endpoints
- **API key authentication** with SHA-256 hashed constant-time comparison (no length oracle, no timing attacks)
- **Helmet security headers** (CSP, HSTS, X-Content-Type-Options, etc.)
- **SSRF protection** (comprehensive, multi-layer):
  - **DNS rebinding protection**: resolves hostnames at fetch time and validates resolved IPs against private ranges (prevents TOCTOU attacks)
  - Blocks all private/reserved IPv4 ranges (RFC 1918, link-local, loopback, CGN, multicast)
  - Blocks IPv6 loopback, link-local, unique-local addresses
  - Blocks IPv6-mapped IPv4 (e.g., `::ffff:127.0.0.1`, `::ffff:7f00:1`)
  - Blocks IPv6 6to4 addresses (`2002::/16`) with embedded private IPv4
  - Blocks IPv6 Teredo addresses (`2001:0000::/32`) with embedded private IPv4
  - Blocks `.internal`, `.local`, `.localhost` domain suffixes
  - Blocks cloud metadata endpoints (169.254.169.254, metadata.google.internal)
  - Blocks decimal IP representations (e.g., `2130706433`)
  - Blocks credentials in URLs
  - Disables redirect following (`redirect: 'error'`) to prevent open-redirect SSRF
  - Uses Node.js `net.isIPv4`/`net.isIPv6` for proper IP classification
- **Header allowlist**: only safe webhook-related headers forwarded (no `Authorization`, `Cookie`, etc.)
- **URL validation**: enforces HTTPS, proper URL parsing via `URL` constructor, no credentials, no fragments
- **Input validation**: length limits, control character rejection, method whitelist, array size limits, UUID format validation on route IDs
- **Prototype pollution prevention**: request bodies sanitized to known fields only
- **Raw body preservation**: original request bytes preserved for HMAC signature integrity
- **Body size limits** on incoming requests
- **Response size limits** (10 MB) to prevent OOM from malicious upstreams
- **Request timeout** on upstream calls
- **Non-root Docker user**
- **No operational metadata** exposed on public endpoints
- **Log injection prevention**: control characters blocked in user-supplied fields
- **Auth failure logging**: failed API key attempts logged with source IP
- **Graceful shutdown**: handles SIGTERM/SIGINT, drains in-flight requests
- **Async I/O with write mutex**: file operations don't block the event loop, serialized to prevent corruption
- **Transactional state management**: in-memory state rolled back on disk write failure
- **Corrupted file backup**: corrupted routes files are backed up before overwrite (max 5 retained)
- **Docker HEALTHCHECK** instruction with dynamic PORT support
- **Production source maps disabled** via separate `tsconfig.build.json`

### Header Forwarding Allowlist

Only these headers are forwarded from incoming webhooks to upstream:

`content-type`, `accept`, `accept-encoding`, `accept-language`, `user-agent`, `x-request-id`, `x-correlation-id`, `x-webhook-id`, `x-webhook-timestamp`, `x-signature`, `x-hub-signature`, `x-hub-signature-256`, `x-linear-signature`, `x-linear-event`, `x-github-event`, `x-github-delivery`, `x-gitlab-event`, `x-gitlab-token`, `x-stripe-signature`, `x-twilio-signature`, `x-slack-signature`, `x-slack-request-timestamp`, `x-elevenlabs-signature`

## Integration with OpenClaw

OpenClaw can programmatically manage proxy routes via the management API:

```typescript
// Create a new webhook route from OpenClaw
const response = await fetch('https://webhook-proxy.railway.app/api/routes', {
  method: 'POST',
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    name: 'New Integration',
    path: 'my-integration',
    targetUrl: 'https://openclaw.railway.app/webhooks/my-integration',
  }),
});
```

## MCP Server

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io) server is included for AI-assisted route management. This allows Claude Desktop, OpenClaw, or any MCP client to manage webhook routes conversationally.

### Available Tools

| Tool | Description |
|---|---|
| `list_routes` | List all configured webhook routes |
| `get_route` | Get details of a specific route by ID |
| `create_route` | Create a new webhook route |
| `update_route` | Update an existing route |
| `delete_route` | Delete a webhook route |

### Setup

```bash
cd mcp-server
npm install
npm run build
```

### Claude Desktop Configuration

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "webhook-proxy": {
      "command": "node",
      "args": ["/path/to/webhook-proxy/mcp-server/dist/index.js"],
      "env": {
        "WEBHOOK_PROXY_URL": "https://your-proxy.railway.app",
        "WEBHOOK_PROXY_API_KEY": "your-api-key"
      }
    }
  }
}
```

### Usage Examples

Once connected, you can ask Claude things like:

- *"List all webhook routes"*
- *"Create a webhook route for Linear that forwards to https://openclaw.railway.app/webhooks/linear"*
- *"Disable the Stripe webhook route"*
- *"Delete the route named 'old-integration'"*

## License

ISC
