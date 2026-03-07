# OpenClaw Webhook Proxy — Integration Guide

## Overview

OpenClaw's `/hooks` endpoints require an authentication header (`x-openclaw-token`) on every request. Most external platforms (Linear, Stripe, GitHub, 11Labs, etc.) do not support setting custom headers on webhook deliveries.

The **Webhook Proxy** solves this by sitting between external platforms and OpenClaw. It receives unauthenticated webhooks, injects the `x-openclaw-token` header, and forwards them to OpenClaw over Railway's internal network.

```
External Platform (Linear, Stripe, etc.)
        |
        | POST https://mortimer-hooks.florianlenz.com/webhooks/linear
        v
+-------------------+
| Webhook Proxy     |  ← Public endpoint, no auth required from sender
|  + Rate limiting  |
|  + Validation     |
|  + Header inject  |
+-------------------+
        |
        | POST http://openclaw.railway.internal:18789/hooks/linear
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

## Environment Variables on Webhook Proxy

These are already configured on the Webhook Proxy Railway service:

| Variable | Value |
|---|---|
| `ALLOWED_MANAGEMENT_HOSTS` | `openclaw.railway.internal` |
| `ALLOWED_INTERNAL_TARGETS` | `openclaw.railway.internal` |

`ALLOWED_INTERNAL_TARGETS` allows OpenClaw's Railway-internal hostname to be used as a `targetUrl` without requiring HTTPS. Without it, the SSRF protection would block `http://openclaw.railway.internal:*` URLs.

## Environment Variables on OpenClaw

These are already configured on the OpenClaw Railway service:

| Variable | Value |
|---|---|
| `WEBHOOK_PROXY_URL` | `http://webhook-proxy.railway.internal:8080` |
| `WEBHOOK_PROXY_API_KEY` | `e1a92734307641d36f78c7cc801afd05d1bb627944fee5bc6ed5de09779dcab2` |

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
    targetUrl: 'http://openclaw.railway.internal:18789/hooks/linear',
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
   - `path`: a URL-safe identifier (e.g., `linear`, `stripe`, `github-issues`)
   - `targetUrl`: `http://openclaw.railway.internal:18789/hooks/<name>` where `<name>` matches the OpenClaw hook handler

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
     "targetUrl": "http://openclaw.railway.internal:18789/hooks/linear"
   }
   ```

2. In Linear → Settings → Webhooks → New Webhook:
   - **URL**: `https://mortimer-hooks.florianlenz.com/webhooks/linear`
   - **Events**: Select desired events

3. Linear sends webhook → Proxy injects `x-openclaw-token` → OpenClaw receives it.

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
        "WEBHOOK_PROXY_API_KEY": "e1a92734307641d36f78c7cc801afd05d1bb627944fee5bc6ed5de09779dcab2"
      }
    }
  }
}
```

Then ask Claude: *"Create a webhook route for Stripe that forwards to OpenClaw"*

## Security Notes

- The proxy's management API is **only accessible from OpenClaw** (`openclaw.railway.internal`)
- External requests to `/api/routes` return **403 Forbidden**
- All webhook forwarding uses Railway's **internal network** (never leaves the cluster)
- OpenClaw's `/hooks` endpoints are behind **Cloudflare Zero Trust** on the public domain
- The proxy injects `x-openclaw-token` automatically — external platforms never see it
- Rate limiting: 100 webhook requests/min per IP, 30 management API requests/min per IP
