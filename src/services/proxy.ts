import type { Request } from 'express';
import { config } from '../config';
import { createLogger } from './logger';
import type { WebhookRoute } from '../types';

const logger = createLogger('Proxy');

/** Max upstream response body size (10 MB) to prevent OOM from malicious upstreams */
const MAX_RESPONSE_BODY_SIZE = 10 * 1024 * 1024;

/**
 * Result of a proxy forwarding operation.
 */
export interface ProxyResult {
  status: number;
  headers: Record<string, string>;
  body: Buffer | string;
}

/**
 * Allowlist of headers to forward from the incoming request to the upstream.
 * Uses an allowlist (not denylist) to prevent accidental leakage of sensitive
 * headers like authorization, cookie, etc.
 *
 * Note: content-length is deliberately excluded so that fetch() can compute
 * the correct value, especially when bodies are re-serialized.
 */
const ALLOWED_FORWARD_HEADERS = new Set([
  'content-type',
  'accept',
  'accept-encoding',
  'accept-language',
  'user-agent',
  'x-request-id',
  'x-correlation-id',
  'x-webhook-id',
  'x-webhook-timestamp',
  'x-signature',
  'x-hub-signature',
  'x-hub-signature-256',
  'x-linear-signature',
  'x-linear-event',
  'x-github-event',
  'x-github-delivery',
  'x-gitlab-event',
  'x-gitlab-token',
  'stripe-signature',
  'x-stripe-signature',
  'x-twilio-signature',
  'x-slack-signature',
  'x-slack-request-timestamp',
  'x-elevenlabs-signature',
  'webhook-id',
  'webhook-timestamp',
  'webhook-signature',
]);

/**
 * Forwards an incoming webhook request to the OpenClaw target,
 * injecting the x-openclaw-token header.
 *
 * Constructs the target URL from FORWARD_BASE_URL + /hooks/ + route.targetPath.
 * No SSRF validation needed — the base URL is operator-controlled via env var.
 *
 * @param req - The incoming Express request
 * @param route - The matched webhook route
 * @returns The proxied response result
 */
export async function forwardWebhook(req: Request, route: WebhookRoute): Promise<ProxyResult> {
  // Construct the full target URL: {FORWARD_BASE_URL}/hooks/{targetPath}
  const targetUrl = `${config.forwardBaseUrl}/hooks/${route.targetPath}`;

  const forwardHeaders: Record<string, string> = {};

  // Forward only allowlisted headers to prevent secret leakage
  for (const [key, value] of Object.entries(req.headers)) {
    if (!ALLOWED_FORWARD_HEADERS.has(key.toLowerCase())) continue;
    if (typeof value === 'string') {
      forwardHeaders[key] = value;
    } else if (Array.isArray(value)) {
      forwardHeaders[key] = value.join(', ');
    }
  }

  // Inject the OpenClaw authentication header.
  // OpenClaw accepts: Authorization: Bearer <token> OR x-openclaw-token: <token>
  // See: https://github.com/openclaw/openclaw/blob/main/docs/automation/webhook.md
  if (config.openClawAuthMode === 'bearer') {
    forwardHeaders['authorization'] = `Bearer ${config.openClawToken}`;
  } else {
    forwardHeaders['x-openclaw-token'] = config.openClawToken;
  }

  // Prepare body — preserve raw bytes to maintain webhook signature integrity.
  // The rawBody property is set by the express.json verify callback in index.ts.
  // Buffer bodies (from express.raw) are forwarded as-is.
  // String bodies (from express.text) are forwarded as-is.
  // For JSON bodies, rawBody preserves original bytes for HMAC integrity.
  let body: Buffer | string | undefined;
  if (req.body) {
    const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
    if (rawBody) {
      // Use preserved raw bytes (maintains HMAC signature integrity)
      body = rawBody;
    } else if (Buffer.isBuffer(req.body)) {
      body = req.body;
    } else if (typeof req.body === 'string') {
      body = req.body;
    } else {
      // Fallback: re-serialize (may break HMAC signatures)
      body = JSON.stringify(req.body);
    }
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.proxyTimeoutMs);

  try {
    const response = await fetch(targetUrl, {
      method: req.method,
      headers: forwardHeaders,
      body: body,
      signal: controller.signal,
      // SECURITY: Do not follow redirects to prevent SSRF via open redirectors.
      // Redirects could lead to unintended endpoints.
      redirect: 'error',
    });

    // Read response with size limit to prevent OOM from malicious upstreams
    const responseBody = await readResponseWithLimit(response, MAX_RESPONSE_BODY_SIZE);

    const responseHeaders: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      responseHeaders[key] = value;
    });

    return {
      status: response.status,
      headers: responseHeaders,
      body: responseBody,
    };
  } catch (err: unknown) {
    if (err instanceof Error && err.name === 'AbortError') {
      return {
        status: 504,
        headers: {},
        body: JSON.stringify({ error: 'Gateway timeout: upstream did not respond in time' }),
      };
    }

    // Detect redirect errors (fetch with redirect: 'error' throws TypeError on redirect)
    if (err instanceof TypeError && err.message.toLowerCase().includes('redirect')) {
      return {
        status: 502,
        headers: {},
        body: JSON.stringify({ error: 'Bad gateway: upstream attempted redirect (not allowed)' }),
      };
    }

    if (err instanceof Error && err.message.includes('Response body exceeded')) {
      return {
        status: 502,
        headers: {},
        body: JSON.stringify({ error: 'Bad gateway: upstream response too large' }),
      };
    }

    const errMsg = err instanceof Error ? err.message : 'Unknown error';
    const cause = err instanceof Error && 'cause' in err && err.cause instanceof Error ? err.cause.message : '';
    logger.error('Failed to forward request', { targetUrl, error: errMsg, ...(cause ? { cause } : {}) });
    return {
      status: 502,
      headers: {},
      body: JSON.stringify({ error: 'Bad gateway: failed to reach upstream' }),
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Reads a response body with a size limit to prevent OOM attacks.
 * Returns a Buffer to preserve binary fidelity.
 *
 * @param response - The fetch Response object
 * @param maxBytes - Maximum allowed response size in bytes
 * @returns The response body as a Buffer
 * @throws Error if the response exceeds the size limit
 */
async function readResponseWithLimit(response: globalThis.Response, maxBytes: number): Promise<Buffer> {
  const reader = response.body?.getReader();
  if (!reader) {
    return Buffer.alloc(0);
  }

  const chunks: Uint8Array[] = [];
  let totalSize = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    totalSize += value.byteLength;
    if (totalSize > maxBytes) {
      reader.cancel();
      throw new Error(`Response body exceeded maximum size of ${maxBytes} bytes`);
    }

    chunks.push(value);
  }

  return Buffer.concat(chunks, totalSize);
}
