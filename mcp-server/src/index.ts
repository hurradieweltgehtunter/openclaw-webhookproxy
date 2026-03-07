#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

/**
 * MCP Server for OpenClaw Webhook Proxy
 *
 * Provides tools to manage webhook routes via the proxy's REST API.
 * Designed for use with Claude Desktop, OpenClaw, or any MCP client.
 *
 * Required environment variables:
 *   WEBHOOK_PROXY_URL  - Base URL of the webhook proxy (e.g., https://webhook-proxy.railway.app)
 *   WEBHOOK_PROXY_API_KEY - API key for the management endpoints
 */

const PROXY_URL = process.env.WEBHOOK_PROXY_URL;
const API_KEY = process.env.WEBHOOK_PROXY_API_KEY;

if (!PROXY_URL) {
  console.error("Fatal: WEBHOOK_PROXY_URL environment variable is required");
  process.exit(1);
}
if (!API_KEY) {
  console.error("Fatal: WEBHOOK_PROXY_API_KEY environment variable is required");
  process.exit(1);
}

/** Base URL with trailing slash stripped */
const baseUrl = PROXY_URL.replace(/\/+$/, "");

/**
 * Makes an authenticated request to the webhook proxy management API.
 */
async function apiRequest(
  method: string,
  path: string,
  body?: Record<string, unknown>
): Promise<{ status: number; data: unknown }> {
  const url = `${baseUrl}${path}`;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${API_KEY}`,
    "Content-Type": "application/json",
  };

  const response = await fetch(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (response.status === 204) {
    return { status: 204, data: null };
  }

  const data = await response.json();
  return { status: response.status, data };
}

/**
 * Formats an API response for the MCP tool result.
 */
function formatResult(
  status: number,
  data: unknown
): { content: Array<{ type: "text"; text: string }>; isError?: boolean } {
  if (status >= 200 && status < 300) {
    return {
      content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    };
  }

  return {
    isError: true,
    content: [
      {
        type: "text",
        text: `API error (${status}): ${JSON.stringify(data, null, 2)}`,
      },
    ],
  };
}

// ── Server Setup ────────────────────────────────────────────────────────────

const server = new McpServer({
  name: "webhook-proxy",
  version: "1.0.0",
});

// ── Tools ───────────────────────────────────────────────────────────────────

server.registerTool(
  "list_routes",
  {
    title: "List Webhook Routes",
    description:
      "List all configured webhook proxy routes. Returns route name, path, target URL, methods, and active status.",
    inputSchema: {},
  },
  async () => {
    try {
      const { status, data } = await apiRequest("GET", "/api/routes");
      return formatResult(status, data);
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `Failed to list routes: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  "get_route",
  {
    title: "Get Webhook Route",
    description:
      "Get full details of a specific webhook route by its ID (UUID).",
    inputSchema: {
      id: z.string().describe("The route UUID (from list_routes)"),
    },
  },
  async ({ id }) => {
    try {
      const { status, data } = await apiRequest("GET", `/api/routes/${encodeURIComponent(id)}`);
      return formatResult(status, data);
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `Failed to get route: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  "create_route",
  {
    title: "Create Webhook Route",
    description:
      "Create a new webhook proxy route. The proxy will forward requests from /webhooks/<path> to the target URL, injecting the OpenClaw authentication header.",
    inputSchema: {
      name: z.string().describe("Human-readable name for the route (e.g., 'Linear Webhook')"),
      path: z
        .string()
        .describe(
          "URL path segment for the incoming webhook endpoint (e.g., 'linear'). Alphanumeric, hyphens, underscores, slashes."
        ),
      targetPath: z
        .string()
        .describe(
          "Path appended to the proxy's FORWARD_BASE_URL/hooks/ for forwarding (e.g., 'callflows/call-completed'). Alphanumeric, hyphens, underscores, slashes."
        ),
      description: z
        .string()
        .optional()
        .describe("Optional description of what this webhook route does"),
      methods: z
        .array(z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]))
        .optional()
        .describe('Allowed HTTP methods (defaults to ["POST"])'),
      hmacSecret: z
        .string()
        .nullable()
        .optional()
        .describe(
          "HMAC shared secret for webhook signature verification. Set to enable signature checking on incoming webhooks. Set to null to disable. For Svix/ElevenLabs, use the whsec_-prefixed secret."
        ),
      hmacHeader: z
        .string()
        .optional()
        .describe(
          'Request header containing the HMAC signature (default: "x-hub-signature-256"). Must not be a reserved HTTP header (host, content-length, authorization, etc.). Common values: "x-hub-signature-256" (GitHub), "x-linear-signature" (Linear), "stripe-signature" (Stripe), "x-slack-signature" (Slack), "webhook-signature" (Svix/ElevenLabs).'
        ),
      hmacAlgorithm: z
        .enum(["sha256", "sha1"])
        .optional()
        .describe(
          'HMAC hash algorithm (default: "sha256"). Note: stripe, slack, and svix modes require "sha256".'
        ),
      hmacEncoding: z
        .enum(["hex", "base64"])
        .optional()
        .describe(
          'Signature encoding (default: "hex"). Note: stripe/slack modes require "hex", svix mode requires "base64".'
        ),
      hmacPrefix: z
        .string()
        .optional()
        .describe(
          'Prefix to strip from the signature header value before comparison (default: "sha256="). Only used in "raw" mode. Examples: "sha256=" (GitHub), "" (Linear, no prefix). Ignored by stripe/slack/svix modes which parse their own header format.'
        ),
      hmacPayloadMode: z
        .enum(["raw", "stripe", "slack", "svix", "elevenlabs"])
        .optional()
        .describe(
          'Payload construction mode (default: "raw"). "raw" = HMAC over raw body (GitHub, Linear); "stripe" = parses t=,v1= header, HMAC over "{timestamp}.{body}"; "elevenlabs" = parses t=,v0= from elevenlabs-signature header, HMAC over "{timestamp}.{body}"; "slack" = reads x-slack-request-timestamp, HMAC over "v0:{timestamp}:{body}"; "svix" = reads webhook-id + webhook-timestamp, HMAC over "{msg_id}.{timestamp}.{body}". Stripe/elevenlabs/slack/svix modes include replay protection (5-min timestamp window).'
        ),
    },
  },
  async ({ name, path, targetPath, description, methods, hmacSecret, hmacHeader, hmacAlgorithm, hmacEncoding, hmacPrefix, hmacPayloadMode }) => {
    try {
      const body: Record<string, unknown> = { name, path, targetPath };
      if (description !== undefined) body.description = description;
      if (methods !== undefined) body.methods = methods;
      if (hmacSecret !== undefined) body.hmacSecret = hmacSecret;
      if (hmacHeader !== undefined) body.hmacHeader = hmacHeader;
      if (hmacAlgorithm !== undefined) body.hmacAlgorithm = hmacAlgorithm;
      if (hmacEncoding !== undefined) body.hmacEncoding = hmacEncoding;
      if (hmacPrefix !== undefined) body.hmacPrefix = hmacPrefix;
      if (hmacPayloadMode !== undefined) body.hmacPayloadMode = hmacPayloadMode;

      const { status, data } = await apiRequest("POST", "/api/routes", body);
      return formatResult(status, data);
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `Failed to create route: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  "update_route",
  {
    title: "Update Webhook Route",
    description:
      "Update an existing webhook route. Only provide the fields you want to change.",
    inputSchema: {
      id: z.string().describe("The route UUID to update"),
      name: z.string().optional().describe("New human-readable name"),
      path: z.string().optional().describe("New incoming webhook path segment"),
      targetPath: z
        .string()
        .optional()
        .describe("New target path for forwarding (appended to FORWARD_BASE_URL/hooks/)"),
      description: z.string().optional().describe("New description"),
      methods: z
        .array(z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]))
        .optional()
        .describe("New allowed HTTP methods"),
      active: z
        .boolean()
        .optional()
        .describe("Enable or disable the route"),
      hmacSecret: z
        .string()
        .nullable()
        .optional()
        .describe(
          "HMAC shared secret. Set a string to enable signature verification, null to disable. For Svix/ElevenLabs, use the whsec_-prefixed secret."
        ),
      hmacHeader: z
        .string()
        .optional()
        .describe(
          'Request header containing the HMAC signature. Must not be a reserved HTTP header. Examples: "x-hub-signature-256" (GitHub), "stripe-signature" (Stripe), "x-slack-signature" (Slack), "webhook-signature" (Svix/ElevenLabs).'
        ),
      hmacAlgorithm: z
        .enum(["sha256", "sha1"])
        .optional()
        .describe(
          'HMAC hash algorithm. Note: stripe, slack, and svix modes require "sha256".'
        ),
      hmacEncoding: z
        .enum(["hex", "base64"])
        .optional()
        .describe(
          'Signature encoding. Note: stripe/slack require "hex", svix requires "base64".'
        ),
      hmacPrefix: z
        .string()
        .optional()
        .describe(
          'Prefix to strip from signature header (only used in "raw" mode). Examples: "sha256=" (GitHub), "" (Linear). Ignored by stripe/slack/svix modes.'
        ),
      hmacPayloadMode: z
        .enum(["raw", "stripe", "slack", "svix", "elevenlabs"])
        .optional()
        .describe(
          'Payload construction mode. "raw" = body only (GitHub, Linear); "stripe" = t=,v1= timestamp.body; "elevenlabs" = t=,v0= timestamp.body; "slack" = v0:timestamp:body; "svix" = msg_id.timestamp.body. Stripe/elevenlabs/slack/svix include replay protection.'
        ),
    },
  },
  async ({ id, name, path, targetPath, description, methods, active, hmacSecret, hmacHeader, hmacAlgorithm, hmacEncoding, hmacPrefix, hmacPayloadMode }) => {
    try {
      const body: Record<string, unknown> = {};
      if (name !== undefined) body.name = name;
      if (path !== undefined) body.path = path;
      if (targetPath !== undefined) body.targetPath = targetPath;
      if (description !== undefined) body.description = description;
      if (methods !== undefined) body.methods = methods;
      if (active !== undefined) body.active = active;
      if (hmacSecret !== undefined) body.hmacSecret = hmacSecret;
      if (hmacHeader !== undefined) body.hmacHeader = hmacHeader;
      if (hmacAlgorithm !== undefined) body.hmacAlgorithm = hmacAlgorithm;
      if (hmacEncoding !== undefined) body.hmacEncoding = hmacEncoding;
      if (hmacPrefix !== undefined) body.hmacPrefix = hmacPrefix;
      if (hmacPayloadMode !== undefined) body.hmacPayloadMode = hmacPayloadMode;

      const { status, data } = await apiRequest(
        "PUT",
        `/api/routes/${encodeURIComponent(id)}`,
        body
      );
      return formatResult(status, data);
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `Failed to update route: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
      };
    }
  }
);

server.registerTool(
  "delete_route",
  {
    title: "Delete Webhook Route",
    description:
      "Permanently delete a webhook route by its ID. This cannot be undone.",
    inputSchema: {
      id: z.string().describe("The route UUID to delete"),
    },
  },
  async ({ id }) => {
    try {
      const { status, data } = await apiRequest(
        "DELETE",
        `/api/routes/${encodeURIComponent(id)}`
      );

      if (status === 204) {
        return {
          content: [{ type: "text" as const, text: "Route deleted successfully." }],
        };
      }
      return formatResult(status, data);
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `Failed to delete route: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
      };
    }
  }
);

// ── Start ───────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(`[MCP] Webhook Proxy MCP server started (proxy: ${baseUrl})`);
}

main().catch((error) => {
  console.error("Fatal MCP server error:", error);
  process.exit(1);
});
