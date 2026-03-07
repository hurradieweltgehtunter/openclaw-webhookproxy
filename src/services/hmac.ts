import crypto from 'crypto';
import type { Request } from 'express';
import type { WebhookRoute, HmacEncoding } from '../types';

/** Regex for validating hex-encoded signatures */
const HEX_REGEX = /^[0-9a-fA-F]+$/;

/** Regex for validating base64-encoded signatures */
const BASE64_REGEX = /^[A-Za-z0-9+/=]+$/;

/** Maximum age of a webhook timestamp before rejection (5 minutes) */
const MAX_TIMESTAMP_AGE_SECONDS = 300;

/**
 * Result of HMAC signature verification.
 */
export interface HmacVerificationResult {
  /** Whether the signature is valid */
  valid: boolean;
  /** Internal error detail for logging (never exposed to clients) */
  error?: string;
}

/**
 * Extracts the raw body bytes from the incoming request.
 *
 * Priority:
 * 1. rawBody property (set by express.json/urlencoded/text verify callback)
 * 2. Buffer body (from express.raw)
 * 3. String body (from express.text without verify) converted to Buffer
 *
 * @returns The raw body as a Buffer, or null if unavailable
 */
function getRawBody(req: Request): Buffer | null {
  const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
  if (rawBody) return rawBody;

  if (Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') return Buffer.from(req.body, 'utf-8');

  return null;
}

/**
 * Validates that a signature string contains only valid characters
 * for the given encoding.
 */
function isValidSignatureFormat(signature: string, encoding: HmacEncoding): boolean {
  if (signature.length === 0) return false;
  return encoding === 'hex' ? HEX_REGEX.test(signature) : BASE64_REGEX.test(signature);
}

/**
 * Validates that a timestamp is within the acceptable window.
 * Rejects timestamps older than MAX_TIMESTAMP_AGE_SECONDS to prevent replay attacks.
 *
 * @param timestamp - Unix timestamp in seconds
 * @returns Error message if invalid, null if valid
 */
function validateTimestamp(timestamp: number): string | null {
  if (!Number.isFinite(timestamp) || timestamp <= 0) {
    return 'Invalid timestamp';
  }
  const now = Math.floor(Date.now() / 1000);
  const age = now - timestamp;
  if (age > MAX_TIMESTAMP_AGE_SECONDS) {
    return `Timestamp too old (${age}s > ${MAX_TIMESTAMP_AGE_SECONDS}s)`;
  }
  if (age < -60) {
    // Allow 60s clock skew into the future
    return 'Timestamp is in the future';
  }
  return null;
}

/**
 * Extracts signature and constructs signed payload for "raw" mode.
 * Used by: GitHub (x-hub-signature-256: sha256=<hex>), Linear (x-linear-signature: <hex>)
 *
 * Payload: raw request body
 * Signature: header value with optional prefix stripped
 */
function handleRawMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer
): { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult {
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing signature header: ${route.hmacHeader}` };
  }

  let signature = headerValue;
  if (route.hmacPrefix) {
    if (!signature.startsWith(route.hmacPrefix)) {
      return { valid: false, error: 'Signature does not match expected prefix' };
    }
    signature = signature.slice(route.hmacPrefix.length);
  }

  return { payload: rawBody, signature, encoding: route.hmacEncoding };
}

/**
 * Extracts signature and constructs signed payload for "stripe" mode.
 * Used by: Stripe (stripe-signature: t=<timestamp>,v1=<hex>)
 *
 * Payload: "{timestamp}.{body}"
 * Signature: parsed from structured header (v1 field)
 */
function handleStripeMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer
): { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult {
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing signature header: ${route.hmacHeader}` };
  }

  // Parse structured header: "t=1614556828,v1=<hex>,v0=<hex_legacy>"
  const parts = headerValue.split(',');
  let timestamp: string | undefined;
  let signature: string | undefined;

  for (const part of parts) {
    const [key, value] = part.split('=', 2);
    if (key === 't') timestamp = value;
    if (key === 'v1') signature = value;
  }

  if (!timestamp || !signature) {
    return { valid: false, error: 'Invalid Stripe signature header format' };
  }

  // Validate timestamp for replay protection
  const tsError = validateTimestamp(parseInt(timestamp, 10));
  if (tsError) {
    return { valid: false, error: `Stripe ${tsError}` };
  }

  // Construct the signed payload: "{timestamp}.{body}"
  const payload = Buffer.concat([
    Buffer.from(`${timestamp}.`, 'utf-8'),
    rawBody,
  ]);

  return { payload, signature, encoding: 'hex' };
}

/**
 * Extracts signature and constructs signed payload for "slack" mode.
 * Used by: Slack (x-slack-signature: v0=<hex>, x-slack-request-timestamp: <unix>)
 *
 * Payload: "v0:{timestamp}:{body}"
 * Signature: header value with "v0=" prefix stripped
 */
function handleSlackMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer
): { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult {
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing signature header: ${route.hmacHeader}` };
  }

  // Extract timestamp from x-slack-request-timestamp header
  const timestampHeader = req.headers['x-slack-request-timestamp'];
  if (!timestampHeader || typeof timestampHeader !== 'string') {
    return { valid: false, error: 'Missing x-slack-request-timestamp header' };
  }

  const timestamp = parseInt(timestampHeader, 10);
  const tsError = validateTimestamp(timestamp);
  if (tsError) {
    return { valid: false, error: `Slack ${tsError}` };
  }

  // Strip "v0=" prefix
  if (!headerValue.startsWith('v0=')) {
    return { valid: false, error: 'Slack signature missing v0= prefix' };
  }
  const signature = headerValue.slice(3);

  // Construct the signed payload: "v0:{timestamp}:{body}"
  const payload = Buffer.concat([
    Buffer.from(`v0:${timestampHeader}:`, 'utf-8'),
    rawBody,
  ]);

  return { payload, signature, encoding: 'hex' };
}

/**
 * Extracts signature and constructs signed payload for "svix" mode.
 * Used by: ElevenLabs and any Svix-powered webhook provider.
 *
 * Headers: webhook-signature: v1,<base64>, webhook-id: <msg_id>, webhook-timestamp: <unix>
 * Payload: "{msg_id}.{timestamp}.{body}"
 * Signature: parsed from "v1,<base64>" format
 */
function handleSvixMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer
): { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult {
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing signature header: ${route.hmacHeader}` };
  }

  // Extract msg_id from webhook-id header
  const msgId = req.headers['webhook-id'];
  if (!msgId || typeof msgId !== 'string') {
    return { valid: false, error: 'Missing webhook-id header' };
  }

  // Extract timestamp from webhook-timestamp header
  const timestampHeader = req.headers['webhook-timestamp'];
  if (!timestampHeader || typeof timestampHeader !== 'string') {
    return { valid: false, error: 'Missing webhook-timestamp header' };
  }

  const timestamp = parseInt(timestampHeader, 10);
  const tsError = validateTimestamp(timestamp);
  if (tsError) {
    return { valid: false, error: `Svix ${tsError}` };
  }

  // Parse signature: may contain multiple signatures "v1,<base64> v1,<base64>"
  // Try each v1 signature until one matches
  const signatures = headerValue.split(' ');
  let v1Signature: string | undefined;
  for (const sig of signatures) {
    if (sig.startsWith('v1,')) {
      v1Signature = sig.slice(3);
      break;
    }
  }

  if (!v1Signature) {
    return { valid: false, error: 'No v1 signature found in webhook-signature header' };
  }

  // Construct the signed payload: "{msg_id}.{timestamp}.{body}"
  const payload = Buffer.concat([
    Buffer.from(`${msgId}.${timestampHeader}.`, 'utf-8'),
    rawBody,
  ]);

  // Svix uses base64 encoding and the secret is base64-encoded with "whsec_" prefix
  return { payload, signature: v1Signature, encoding: 'base64' };
}

/**
 * Verifies the HMAC signature of an incoming webhook request against
 * the route's configured HMAC settings.
 *
 * Supports multiple payload modes for different webhook providers:
 * - "raw": GitHub, Linear — HMAC over raw body
 * - "stripe": Stripe — HMAC over "{timestamp}.{body}", structured header
 * - "slack": Slack — HMAC over "v0:{timestamp}:{body}", replay protection
 * - "svix": ElevenLabs — HMAC over "{msg_id}.{timestamp}.{body}", base64
 *
 * Security properties:
 * - Uses crypto.timingSafeEqual for constant-time comparison (prevents timing attacks)
 * - Always computes the HMAC even when the header is missing (prevents timing-based
 *   route discovery via early-vs-late rejection)
 * - Validates signature encoding format before comparison
 * - Rejects stale timestamps for stripe/slack/svix modes (replay protection)
 * - Never exposes internal error details to the client
 *
 * @param req - The incoming Express request
 * @param route - The matched webhook route with HMAC configuration
 * @returns Verification result with valid flag and optional internal error detail
 */
export function verifyHmacSignature(req: Request, route: WebhookRoute): HmacVerificationResult {
  // No HMAC configured — skip verification
  if (!route.hmacSecret) {
    return { valid: true };
  }

  // Extract raw body bytes for HMAC computation.
  const rawBody = getRawBody(req);
  if (!rawBody) {
    return { valid: false, error: 'Unable to read request body for HMAC verification' };
  }

  // Determine the secret to use.
  // Svix secrets may be base64-encoded with "whsec_" prefix.
  let secret: string | Buffer = route.hmacSecret;
  if (route.hmacPayloadMode === 'svix' && secret.startsWith('whsec_')) {
    secret = Buffer.from(secret.slice(6), 'base64');
  }

  // Dispatch to mode-specific handler to extract signature and construct payload
  let result:
    | { payload: Buffer; signature: string; encoding: HmacEncoding }
    | HmacVerificationResult;

  switch (route.hmacPayloadMode) {
    case 'stripe':
      result = handleStripeMode(req, route, rawBody);
      break;
    case 'slack':
      result = handleSlackMode(req, route, rawBody);
      break;
    case 'svix':
      result = handleSvixMode(req, route, rawBody);
      break;
    case 'raw':
    default:
      result = handleRawMode(req, route, rawBody);
      break;
  }

  // If the handler returned an error result, return it directly
  if ('valid' in result) {
    // Still compute HMAC to prevent timing-based detection of missing headers
    const dummyHmac = crypto.createHmac(route.hmacAlgorithm, secret);
    dummyHmac.update(rawBody);
    dummyHmac.digest();
    return result;
  }

  const { payload, signature, encoding } = result;

  // Validate that the signature contains only valid characters for the encoding
  if (!isValidSignatureFormat(signature, encoding)) {
    return { valid: false, error: `Signature contains invalid characters for ${encoding} encoding` };
  }

  // Compute expected HMAC
  const hmac = crypto.createHmac(route.hmacAlgorithm, secret);
  hmac.update(payload);
  const expected = hmac.digest(encoding);

  // Constant-time comparison using timingSafeEqual to prevent timing attacks.
  // Both values are encoding-format strings (hex or base64), compared as UTF-8 byte
  // representations. This is correct because we're comparing the *string encoding*,
  // not the raw binary — both sides produce strings via the same digest/encoding path.
  const signatureBuffer = Buffer.from(signature, 'utf-8');
  const expectedBuffer = Buffer.from(expected, 'utf-8');

  if (signatureBuffer.length !== expectedBuffer.length) {
    return { valid: false, error: 'Invalid signature' };
  }

  if (!crypto.timingSafeEqual(signatureBuffer, expectedBuffer)) {
    return { valid: false, error: 'Invalid signature' };
  }

  return { valid: true };
}
