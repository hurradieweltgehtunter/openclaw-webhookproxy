# Deployment and Operations

## Environment Variables

### Required

| Variable | Description | Example |
|---|---|---|
| `WEBHOOK_PROXY_API_KEY` | API key for management endpoints. Min 32 chars. Generate with `openssl rand -hex 32`. | `a1b2c3d4...` (64 hex chars) |
| `OPENCLAW_HOOKS_TOKEN` | OpenClaw `hooks.token` value. Injected into forwarded requests. | `your-openclaw-token` |
| `FORWARD_BASE_URL` | Base URL for forwarding. Proxy appends `/hooks/{targetPath}`. Must be HTTP or HTTPS. | `http://openclaw.railway.internal:18789` |

### Optional

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | Server port. Railway sets this automatically. |
| `OPENCLAW_AUTH_MODE` | `header` | Token injection mode: `header` (sends `x-openclaw-token`) or `bearer` (sends `Authorization: Bearer`). |
| `ROUTES_FILE_PATH` | `./data/routes.json` | Path to persistent routes JSON file. |
| `RATE_LIMIT_WEBHOOK_MAX` | `100` | Max webhook requests per IP per window. Min 1. |
| `RATE_LIMIT_WEBHOOK_WINDOW_MINUTES` | `1` | Webhook rate limit window in minutes. Min 1. |
| `RATE_LIMIT_API_MAX` | `30` | Max management API requests per IP per window. Min 1. |
| `RATE_LIMIT_API_WINDOW_MINUTES` | `1` | Management API rate limit window in minutes. Min 1. |
| `MAX_BODY_SIZE` | `5mb` | Max request body size (Express format). |
| `PROXY_TIMEOUT_MS` | `30000` | Upstream request timeout in milliseconds. Min 1000. |
| `ALLOWED_MANAGEMENT_HOSTS` | *(none -- all allowed)* | Comma-separated IPs, CIDR ranges (IPv4 and IPv6), or hostnames. If set, only these can access `/api/*`. Hostnames are re-resolved periodically. |
| `DNS_REFRESH_INTERVAL_MS` | `60000` | Interval for re-resolving hostnames in `ALLOWED_MANAGEMENT_HOSTS` (ms). |
| `NODE_ENV` | `production` | Node environment. |
| `ALLOWED_INTERNAL_TARGETS` | *(none)* | **Deprecated.** No longer used. Kept for backward compatibility. |

Configuration is loaded in `src/config.ts`. Validation runs at startup via `validateConfig()` (`src/config.ts:87-118`).

## Railway Deployment

### Steps

1. **Create a service** from this repository in your Railway project.
2. **Add a Volume** mounted at `/app/data` -- this persists route data across deploys.
3. **Set environment variables**:
   - `WEBHOOK_PROXY_API_KEY` (generate with `openssl rand -hex 32`)
   - `OPENCLAW_HOOKS_TOKEN` (your OpenClaw hooks.token)
   - `FORWARD_BASE_URL` (e.g., `http://openclaw.railway.internal:18789`)
   - `ROUTES_FILE_PATH=/app/data/routes.json`
   - `ALLOWED_MANAGEMENT_HOSTS=openclaw.railway.internal` (recommended)
4. **Deploy.** Railway auto-builds using the `Dockerfile`.

### Volume Mount

The volume at `/app/data` stores `routes.json`. Without it, routes are lost on every deploy. The Dockerfile creates `/app/data` and sets ownership to `appuser` (`Dockerfile:28`). The entrypoint script fixes volume permissions at runtime since Railway mounts volumes as root (`Dockerfile:32`).

### DNS / Domain Configuration

- **Public webhook endpoint**: Assign a custom domain (e.g., `mortimer-hooks.florianlenz.com`) to the Railway service. External platforms send webhooks to `https://<domain>/webhooks/<path>`.
- **Internal management API**: Use Railway's internal DNS (e.g., `http://webhook-proxy.railway.internal:8080`) for OpenClaw to manage routes. Set `ALLOWED_MANAGEMENT_HOSTS` to restrict access.
- **Internal forwarding**: The proxy forwards to OpenClaw via Railway internal DNS (e.g., `http://openclaw.railway.internal:18789`). Traffic never leaves the Railway cluster.

### Networking Architecture

```
Internet
    |
    v
[Custom Domain: mortimer-hooks.florianlenz.com]
    |
    v
[Railway Service: webhook-proxy]  <-- Public: /webhooks/*, /health
    |                                  Internal only: /api/*
    | Railway internal network
    v
[Railway Service: openclaw]  -- http://openclaw.railway.internal:18789
```

## Health Check

### `GET /health`

Returns `{"status":"ok"}` with HTTP 200. No authentication required.

The Dockerfile includes a `HEALTHCHECK` instruction (`Dockerfile:40-41`) that queries this endpoint every 30 seconds with a 5-second timeout and 10-second start period.

## Docker Build

Multi-stage build (`Dockerfile`):

1. **Builder stage** (`node:22-alpine`): Installs all deps, compiles TypeScript via `tsc -p tsconfig.build.json`.
2. **Production stage** (`node:22-alpine`): Installs production deps only (`npm ci --omit=dev`), copies compiled JS, creates non-root user (`appuser`), installs `su-exec` for permission management.

The entrypoint (`/app/entrypoint.sh`) fixes volume ownership then drops to `appuser` via `su-exec`.

```bash
# Build locally
docker build -t webhook-proxy .

# Run
docker run -p 3000:3000 \
  -e WEBHOOK_PROXY_API_KEY="$(openssl rand -hex 32)" \
  -e OPENCLAW_HOOKS_TOKEN="your-token" \
  -e FORWARD_BASE_URL="http://openclaw:18789" \
  -v webhook-data:/app/data \
  webhook-proxy
```

## Monitoring and Log Interpretation

The proxy uses structured console logging with bracketed tags:

| Tag | Source | Description |
|---|---|---|
| `[Server]` | `src/index.ts` | Startup, shutdown, environment info |
| `[RouteStore]` | `src/services/routeStore.ts` | Route CRUD operations, file load/save, migrations |
| `[Webhook]` | `src/routes/webhook.ts` | HMAC failures, forwarding errors |
| `[HMAC]` | `src/services/hmac.ts` | Timestamp validation warnings |
| `[Proxy]` | `src/services/proxy.ts` | Upstream connection failures |
| `[Auth]` | `src/middleware/auth.ts` | Failed API key attempts (with source IP) |
| `[Management]` | `src/routes/management.ts` | Route creation/update/delete failures |
| `[HostAllowlist]` | `src/middleware/hostAllowlist.ts` | Allowlist initialization, denied requests |
| `[MCP]` | `mcp-server/src/index.ts` | MCP server startup |

### Key log patterns to watch

- `[Auth] Failed API key attempt from <ip>` -- brute-force attempts
- `[Webhook] HMAC verification failed for route "<path>"` -- signature mismatches (misconfiguration or forged requests)
- `[Proxy] Failed to forward to <url>` -- upstream connectivity issues
- `[RouteStore] Backed up corrupted file to <path>` -- routes file corruption (investigate volume health)
- `[HMAC] Timestamp too old` -- clock sync issues or delayed webhook delivery

## Common Operational Issues

### Routes lost after deploy
**Cause**: No volume mounted at `/app/data`.
**Fix**: Add a Railway volume at `/app/data` and set `ROUTES_FILE_PATH=/app/data/routes.json`.

### 403 on management API
**Cause**: `ALLOWED_MANAGEMENT_HOSTS` is set and the client IP is not in the list.
**Fix**: Check the client's IP and add it to the allowlist. Hostnames are re-resolved every 60s (configurable via `DNS_REFRESH_INTERVAL_MS`), so IP changes from redeployments are handled automatically.

### 502 Bad Gateway
**Cause**: Upstream (OpenClaw) is unreachable, attempted a redirect, or returned a response larger than 10 MB.
**Fix**: Verify `FORWARD_BASE_URL` is correct and the target service is running. Check Railway internal DNS.

### 504 Gateway Timeout
**Cause**: Upstream did not respond within `PROXY_TIMEOUT_MS` (default 30s).
**Fix**: Increase `PROXY_TIMEOUT_MS` or investigate upstream performance.

### HMAC verification failures after body changes
**Cause**: A CDN, WAF, or reverse proxy modified the request body before it reached the webhook proxy.
**Fix**: Ensure the proxy receives the original unmodified bytes. The proxy preserves raw bytes via `verify` callbacks in the body parsers.

### Permission errors on volume mount
**Cause**: Railway mounts volumes as root, but the app runs as `appuser`.
**Fix**: The entrypoint script already handles this (`chown -R appuser:appgroup /app/data`). If it persists, check the entrypoint is being used.

## Graceful Shutdown

The server handles `SIGTERM` and `SIGINT` signals (`src/index.ts:96-110`):
1. Stops accepting new connections
2. Waits for in-flight requests to complete
3. Force-exits after 10 seconds if connections don't close

## Cross-References

- Architecture: [ARCHITECTURE.md](./ARCHITECTURE.md)
- API reference: [API.md](./API.md)
- Development setup: [DEVELOPMENT.md](./DEVELOPMENT.md)
