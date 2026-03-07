# Development Guide

## Prerequisites

- Node.js >= 20.0.0
- npm

## Local Setup

```bash
cp .env.example .env
# Fill in required values: WEBHOOK_PROXY_API_KEY, OPENCLAW_HOOKS_TOKEN, FORWARD_BASE_URL
npm install
npm run dev          # ts-node src/index.ts
```

## Scripts

| Script | Command | Description |
|---|---|---|
| `dev` | `ts-node src/index.ts` | Run locally with TypeScript |
| `build` | `tsc` | Compile to `dist/` |
| `start` | `node dist/index.js` | Run compiled output |
| `typecheck` | `tsc --noEmit` | Type-check without emitting |

## Project Structure

```
src/
├── index.ts                    # Express app setup, middleware stack, startup
├── config.ts                   # Environment variable parsing and validation
├── types.ts                    # Core TypeScript interfaces (WebhookRoute, payloads)
├── errors.ts                   # Custom error classes (RouteNotFoundError, RouteConflictError)
├── routes/
│   ├── webhook.ts              # POST /webhooks/* — incoming webhook handler
│   └── management.ts           # /api/routes CRUD — management API
├── services/
│   ├── logger.ts               # Zero-dependency structured logger
│   ├── proxy.ts                # HTTP forwarding to OpenClaw (URL construction, timeout)
│   ├── routeStore.ts           # Route CRUD with file persistence and write mutex
│   └── hmac.ts                 # HMAC signature verification (5 payload modes)
└── middleware/
    ├── auth.ts                 # Bearer token authentication (constant-time compare)
    ├── validation.ts           # Input validation for route create/update
    ├── rateLimiter.ts          # Per-IP rate limiting (webhook + API)
    └── hostAllowlist.ts        # IP/CIDR/hostname restriction for management API

mcp-server/
└── src/index.ts                # MCP server for AI-assisted route management
```

## Key Design Decisions

- **Zero external logging deps** — `src/services/logger.ts` outputs structured JSON (prod) or human-readable (dev)
- **Single-instance file persistence** — routes in JSON with atomic writes (write-to-temp, rename)
- **Write mutex** — async promise chain serializes disk writes
- **FORWARD_BASE_URL** — operator-controlled env var eliminates SSRF risk. Routes only specify `targetPath`
- **Express 5** — uses wildcard `/{*path}` syntax for webhook routing

## Adding a New HMAC Payload Mode

1. Add mode to `HmacPayloadMode` in `src/types.ts`
2. Add handler in `src/services/hmac.ts` (see `handleTimestampDotBodyMode` or `handleSlackMode`)
3. Add to `switch` in `verifyHmacSignature()` at `src/services/hmac.ts`
4. Add to validation sets: `ALLOWED_HMAC_PAYLOAD_MODES` in `src/middleware/validation.ts`, `VALID_HMAC_PAYLOAD_MODES` in `src/services/routeStore.ts`
5. Add mode compat checks in `validateHmacFields()` if mode requires specific algo/encoding
6. Update MCP enums in `mcp-server/src/index.ts` (both create_route and update_route)
7. Update `docs/HMAC.md` and `README.md`

## Docker

Two-stage build: `node:22-alpine` builder + production. Runs as non-root `appuser`. Health check on `/health`.
