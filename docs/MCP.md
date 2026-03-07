# MCP Server Documentation

## Overview

The MCP (Model Context Protocol) server at `mcp-server/` allows AI assistants (Claude Desktop, OpenClaw, any MCP client) to manage webhook routes conversationally.

It is a thin wrapper around the management REST API — every MCP tool maps to one API call.

## Required Environment Variables

| Variable | Description |
|---|---|
| `WEBHOOK_PROXY_URL` | Base URL of the webhook proxy (e.g., `http://webhook-proxy.railway.internal:8080`) |
| `WEBHOOK_PROXY_API_KEY` | API key for Bearer auth |

## Available Tools

### `list_routes`
List all configured webhook routes. No parameters.

### `get_route`
Get details of a specific route.
- `id` (string, required) — Route UUID

### `create_route`
Create a new webhook route.
- `name` (string, required) — Human-readable name
- `path` (string, required) — Incoming webhook path segment
- `targetPath` (string, required) — Forwarding path (appended to FORWARD_BASE_URL/hooks/)
- `description` (string, optional)
- `methods` (string[], optional) — Default: `["POST"]`
- `hmacSecret` (string|null, optional) — HMAC secret for verification
- `hmacHeader` (string, optional) — Signature header name
- `hmacAlgorithm` (`sha256`|`sha1`, optional)
- `hmacEncoding` (`hex`|`base64`, optional)
- `hmacPrefix` (string, optional) — Prefix to strip (raw mode only)
- `hmacPayloadMode` (`raw`|`stripe`|`elevenlabs`|`slack`|`svix`, optional)

### `update_route`
Update an existing route. Only provide fields to change.
- `id` (string, required) — Route UUID
- All `create_route` fields (optional) plus `active` (boolean)

### `delete_route`
Delete a route permanently.
- `id` (string, required) — Route UUID

## Claude Desktop Setup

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

## Building

```bash
cd mcp-server
npm install
npm run build    # tsc output to dist/
```

## How It Works

1. MCP client sends a tool call (e.g., `create_route`)
2. MCP server makes an authenticated HTTP request to `{WEBHOOK_PROXY_URL}/api/routes`
3. Response is formatted and returned to the MCP client

The MCP server uses `console.error` for its own logs (MCP convention — stderr is for server messages, stdout is for MCP protocol).
