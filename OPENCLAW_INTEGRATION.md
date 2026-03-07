# OpenClaw Webhook Proxy — Integration Guide

## Overview

OpenClaw's `/hooks` endpoints require an authentication header (`x-openclaw-token`) on every request. Most external platforms (Linear, Stripe, GitHub, 11Labs, etc.) do not support setting custom headers on webhook deliveries.

The **Webhook Proxy** solves this by sitting between external platforms and OpenClaw. It receives unauthenticated webhooks, optionally verifies HMAC signatures, injects the `x-openclaw-token` header, and forwards them to OpenClaw over Railway's internal network.

```
External Platform (Linear, Stripe, etc.)
        |
        | POST https://mortimer-hooks.florianlenz.com/webhooks/linear
        v
+-------------------+
| Webhook Proxy     |  ← Public endpoint, no auth required from sender
|  + Rate limiting  |
|  + HMAC verify    |
|  + Validation     |
|  + Header inject  |
+-------------------+
        |
        | POST {FORWARD_BASE_URL}/hooks/{targetPath}
        | + x-openclaw-token: <token>
        v
+-------------------+
| OpenClaw          |  ← Internal only, protected by Cloudflare Zero Trust
+-------------------+
```

## Network Architecture

| Component | URL | Access |
|---|---|---|
| Webhook Proxy (public) | `https://mortimer-hooks.florianlenz.com` | Public — receives webhooks from external platforms |
| Webhook Proxy (internal) | `http://webhook-proxy.railway.internal:8080` | Railway internal — for OpenClaw to manage routes |
| OpenClaw (internal) | `http://openclaw.railway.internal:18789` | Railway internal — proxy forwards webhooks here |
| OpenClaw (public) | `https://mortimer.florianlenz.com` | Behind Cloudflare Zero Trust — `/hooks/*` not publicly accessible |

The management API (`/api/routes`) is restricted to `openclaw.railway.internal` via host allowlisting. Only OpenClaw can create, update, or delete routes.

## URL Construction

The proxy constructs the forwarding URL automatically:

```
{FORWARD_BASE_URL}/hooks/{targetPath}
```

For example, with `FORWARD_BASE_URL=http://openclaw.railway.internal:18789` and a route with `targetPath: "callflows/call-completed"`:

```
http://openclaw.railway.internal:18789/hooks/callflows/call-completed
```

The `/hooks/` segment is fixed — it matches OpenClaw's webhook endpoint convention.

## Environment Variables on Webhook Proxy

These are already configured on the Webhook Proxy Railway service:

| Variable | Value |
|---|---|
| `FORWARD_BASE_URL` | `http://openclaw.railway.internal:18789` |
| `ALLOWED_MANAGEMENT_HOSTS` | `openclaw.railway.internal` |

## Environment Variables on OpenClaw

These are already configured on the OpenClaw Railway service:

| Variable | Value |
|---|---|
| `WEBHOOK_PROXY_URL` | `http://webhook-proxy.railway.internal:8080` |
| `WEBHOOK_PROXY_API_KEY` | *(configured)* |

## Managing Routes from OpenClaw

### Create a Webhook Route

When OpenClaw needs to receive webhooks from a new platform:

```typescript
const response = await fetch(`${process.env.WEBHOOK_PROXY_URL}/api/routes`, {
  method: 'POST',
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    name: 'Linear Webhook',
    path: 'linear',
    targetPath: 'linear',
    description: 'Linear issue and project events',
    methods: ['POST'],
  }),
});

const route = await response.json();
// route.id = "550e8400-e29b-41d4-..."
```

After creation, configure the external platform to send webhooks to:
```
https://mortimer-hooks.florianlenz.com/webhooks/linear
```

### Create a Route with HMAC Verification

```typescript
// ElevenLabs example
const response = await fetch(`${process.env.WEBHOOK_PROXY_URL}/api/routes`, {
  method: 'POST',
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    name: 'ElevenLabs Call Completed',
    path: 'callflows/call-completed',
    targetPath: 'callflows/call-completed',
    hmacSecret: '<your-elevenlabs-webhook-secret>',
    hmacHeader: 'elevenlabs-signature',
    hmacPayloadMode: 'elevenlabs',
  }),
});
```

### List All Routes

```typescript
const response = await fetch(`${process.env.WEBHOOK_PROXY_URL}/api/routes`, {
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
  },
});

const { count, routes } = await response.json();
```

### Update a Route

```typescript
await fetch(`${process.env.WEBHOOK_PROXY_URL}/api/routes/${routeId}`, {
  method: 'PUT',
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    active: false, // Disable the route
  }),
});
```

### Delete a Route

```typescript
await fetch(`${process.env.WEBHOOK_PROXY_URL}/api/routes/${routeId}`, {
  method: 'DELETE',
  headers: {
    'Authorization': `Bearer ${process.env.WEBHOOK_PROXY_API_KEY}`,
  },
});
// Returns 204 No Content on success
```

## Setting Up a New Webhook Integration (Step by Step)

1. **Create a route** via the management API (see above), using:
   - `path`: a URL-safe identifier for the incoming webhook (e.g., `linear`, `callflows/call-completed`)
   - `targetPath`: the path appended to `FORWARD_BASE_URL/hooks/` (often the same as `path`)
   - HMAC fields if the platform supports signature verification

2. **Configure the external platform** to send webhooks to:
   ```
   https://mortimer-hooks.florianlenz.com/webhooks/<path>
   ```

3. **No authentication needed** on the external platform side — the proxy handles it.

4. **Test** by triggering a webhook from the platform and checking OpenClaw's logs.

## Example: Linear Integration

1. Create the route:
   ```
   POST http://webhook-proxy.railway.internal:8080/api/routes
   {
     "name": "Linear",
     "path": "linear",
     "targetPath": "linear",
     "hmacSecret": "<linear-webhook-secret>",
     "hmacHeader": "x-linear-signature",
     "hmacPrefix": "",
     "hmacPayloadMode": "raw"
   }
   ```

2. In Linear → Settings → Webhooks → New Webhook:
   - **URL**: `https://mortimer-hooks.florianlenz.com/webhooks/linear`
   - **Events**: Select desired events

3. Linear sends webhook → Proxy verifies signature → Injects `x-openclaw-token` → OpenClaw receives it.

## MCP Server (AI-Assisted Route Management)

An MCP server is included for managing routes conversationally via Claude or any MCP client.

### Claude Desktop Configuration

```json
{
  "mcpServers": {
    "webhook-proxy": {
      "command": "node",
      "args": ["/path/to/webhook-proxy/mcp-server/dist/index.js"],
      "env": {
        "WEBHOOK_PROXY_URL": "http://webhook-proxy.railway.internal:8080",
        "WEBHOOK_PROXY_API_KEY": "<your-api-key>"
      }
    }
  }
}
```

Then ask Claude: *"Create a webhook route for ElevenLabs call-completed with HMAC verification"*

## Security Notes

- The proxy's management API is **only accessible from OpenClaw** (`openclaw.railway.internal`)
- External requests to `/api/routes` return **403 Forbidden**
- All webhook forwarding uses Railway's **internal network** (never leaves the cluster)
- The forwarding base URL is **operator-controlled** via `FORWARD_BASE_URL` env var (no SSRF risk)
- HMAC signature verification prevents forged webhooks (per-route, optional)
- OpenClaw's `/hooks` endpoints are behind **Cloudflare Zero Trust** on the public domain
- The proxy injects `x-openclaw-token` automatically — external platforms never see it
- Rate limiting: 100 webhook requests/min per IP, 30 management API requests/min per IP
