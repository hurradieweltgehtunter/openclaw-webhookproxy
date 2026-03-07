import crypto from 'crypto';
import type { Request } from 'express';
import { createLogger } from './logger';
import type { WebhookRoute, HmacEncoding } from '../types';

const logger = createLogger('HMAC');

/** Regex for validating hex-encoded signatures */
const HEX_REGEX = /^[0-9a-fA-F]+$/;

/** Regex for validating base64-encoded signatures */
const BASE64_REGEX = /^[A-Za-z0-9+/=]+$/;

/** Regex for validating decimal integer strings */
const DECIMAL_INT_REGEX = /^\d+$/;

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
 * @param timestampStr - Raw timestamp string from header
 * @returns Error message if invalid, null if valid
 */
function validateTimestamp(timestampStr: string): string | null {
  if (!DECIMAL_INT_REGEX.test(timestampStr)) {
    return 'Timestamp must be a decimal integer';
  }
  const timestamp = parseInt(timestampStr, 10);
  if (!Number.isFinite(timestamp) || timestamp <= 0) {
    return 'Invalid timestamp value';
  }
  const now = Math.floor(Date.now() / 1000);
  const age = now - timestamp;
  if (age > MAX_TIMESTAMP_AGE_SECONDS) {
    logger.warn('Timestamp too old', { ageSeconds: age, maxAgeSeconds: MAX_TIMESTAMP_AGE_SECONDS, serverTime: now, webhookTime: timestamp });
    return `Timestamp too old (${age}s > ${MAX_TIMESTAMP_AGE_SECONDS}s)`;
  }
  if (age < -60) {
    logger.warn('Timestamp in future', { offsetSeconds: -age, serverTime: now, webhookTime: timestamp });
    return 'Timestamp is in the future';
  }
  return null;
}

/**
 * Performs constant-time comparison of a provided signature against an expected value.
 * Uses crypto.timingSafeEqual. The length check is unavoidable (timingSafeEqual requires
 * equal-length buffers), but the HMAC is always computed before reaching this point,
 * so the overall timing is dominated by the HMAC computation.
 */
function safeCompare(signature: string, expected: string): boolean {
  const sigBuf = Buffer.from(signature, 'utf-8');
  const expBuf = Buffer.from(expected, 'utf-8');
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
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
 * Extracts signature and constructs signed payload for timestamp-dot-body modes.
 * Used by: Stripe (stripe-signature: t=<timestamp>,v1=<hex>)
 *          ElevenLabs (elevenlabs-signature: t=<timestamp>,v0=<hex>)
 *
 * Payload: "{timestamp}.{body}"
 * Signature: parsed from structured header (versionKey field)
 *
 * @param versionKey - The signature version key to extract (e.g., "v1" for Stripe, "v0" for ElevenLabs)
 * @param modeName - Human-readable mode name for error messages
 */
function handleTimestampDotBodyMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer,
  versionKey: string,
  modeName: string
): { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult {
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing signature header: ${route.hmacHeader}` };
  }

  // Parse structured header: "t=1614556828,v1=<hex>" or "t=1614556828,v0=<hex>"
  const parts = headerValue.split(',');
  let timestamp: string | undefined;
  let signature: string | undefined;

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx);
    const value = part.slice(eqIdx + 1);
    if (key === 't') timestamp = value;
    if (key === versionKey) signature = value;
  }

  if (!timestamp || !signature) {
    return { valid: false, error: `Invalid ${modeName} signature header format` };
  }

  const tsError = validateTimestamp(timestamp);
  if (tsError) {
    return { valid: false, error: `${modeName}: ${tsError}` };
  }

  // Construct the signed payload: "{timestamp}.{body}"
  const payload = Buffer.concat([
    Buffer.from(`${timestamp}.`, 'utf-8'),
    rawBody,
  ]);

  return { payload, signature: signature.trim(), encoding: 'hex' };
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

  const trimmedTimestamp = timestampHeader.trim();
  const tsError = validateTimestamp(trimmedTimestamp);
  if (tsError) {
    return { valid: false, error: `Slack: ${tsError}` };
  }

  // Strip "v0=" prefix
  if (!headerValue.startsWith('v0=')) {
    return { valid: false, error: 'Slack signature missing v0= prefix' };
  }
  const signature = headerValue.slice(3).trim();
  if (signature.length === 0) {
    return { valid: false, error: 'Slack signature value is empty' };
  }

  // Construct the signed payload: "v0:{timestamp}:{body}"
  const payload = Buffer.concat([
    Buffer.from(`v0:${trimmedTimestamp}:`, 'utf-8'),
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
 * Signature: parsed from "v1,<base64>" format (may contain multiple signatures for key rotation)
 */
function handleSvixMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer
): { payload: Buffer; signatures: string[]; encoding: HmacEncoding } | HmacVerificationResult {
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

  const trimmedTimestamp = timestampHeader.trim();
  const tsError = validateTimestamp(trimmedTimestamp);
  if (tsError) {
    return { valid: false, error: `Svix: ${tsError}` };
  }

  // Parse all v1 signatures (Svix supports multiple for key rotation)
  const signatureParts = headerValue.trim().split(/\s+/);
  const v1Signatures: string[] = [];
  for (const sig of signatureParts) {
    if (sig.startsWith('v1,')) {
      const value = sig.slice(3).trim();
      if (value.length > 0) {
        v1Signatures.push(value);
      }
    }
  }

  if (v1Signatures.length === 0) {
    return { valid: false, error: 'No v1 signature found in webhook-signature header' };
  }

  // Construct the signed payload: "{msg_id}.{timestamp}.{body}"
  const payload = Buffer.concat([
    Buffer.from(`${msgId}.${trimmedTimestamp}.`, 'utf-8'),
    rawBody,
  ]);

  return { payload, signatures: v1Signatures, encoding: 'base64' };
}

/**
 * Verifies the HMAC signature of an incoming webhook request against
 * the route's configured HMAC settings.
 *
 * Supports multiple payload modes for different webhook providers:
 * - "raw": GitHub, Linear — HMAC over raw body
 * - "stripe": Stripe — HMAC over "{timestamp}.{body}", structured header
 * - "slack": Slack — HMAC over "v0:{timestamp}:{body}", replay protection
 * - "svix": Svix-powered providers — HMAC over "{msg_id}.{timestamp}.{body}", base64
 * - "elevenlabs": ElevenLabs — HMAC over "{timestamp}.{body}", "t=<ts>,v0=<hex>" header
 *
 * Security properties:
 * - Uses crypto.timingSafeEqual for constant-time comparison (prevents timing attacks)
 * - Always computes the HMAC even when the header is missing (prevents timing-based
 *   route discovery via early-vs-late rejection)
 * - Validates signature encoding format before comparison
 * - Rejects stale timestamps for stripe/slack/svix modes (replay protection)
 * - Svix mode tries all v1 signatures for key rotation support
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
  // An empty Buffer is valid (webhooks with empty payloads).
  const rawBody = getRawBody(req);
  if (rawBody === null) {
    return { valid: false, error: 'Unable to read request body for HMAC verification' };
  }

  // Determine the secret to use.
  // Svix secrets may be base64-encoded with "whsec_" prefix.
  let secret: string | Buffer = route.hmacSecret;
  if (route.hmacPayloadMode === 'svix' && typeof secret === 'string' && secret.startsWith('whsec_')) {
    const base64Part = secret.slice(6);
    if (!BASE64_REGEX.test(base64Part) || base64Part.length === 0) {
      return { valid: false, error: 'Invalid base64-encoded Svix secret (whsec_ prefix)' };
    }
    const decoded = Buffer.from(base64Part, 'base64');
    if (decoded.length === 0) {
      return { valid: false, error: 'Decoded Svix secret is empty' };
    }
    secret = decoded;
  }

  // Dispatch to mode-specific handler to extract signature and construct payload
  switch (route.hmacPayloadMode) {
    case 'svix':
      return verifySvixMode(req, route, rawBody, secret);
    case 'stripe':
      return verifyStandardMode(handleTimestampDotBodyMode(req, route, rawBody, 'v1', 'Stripe'), route, rawBody, secret);
    case 'elevenlabs':
      return verifyStandardMode(handleTimestampDotBodyMode(req, route, rawBody, 'v0', 'ElevenLabs'), route, rawBody, secret);
    case 'slack':
      return verifyStandardMode(handleSlackMode(req, route, rawBody), route, rawBody, secret);
    case 'raw':
    default:
      return verifyStandardMode(handleRawMode(req, route, rawBody), route, rawBody, secret);
  }
}

/**
 * Verifies a standard (single-signature) HMAC mode: raw, stripe, slack.
 */
function verifyStandardMode(
  handlerResult: { payload: Buffer; signature: string; encoding: HmacEncoding } | HmacVerificationResult,
  route: WebhookRoute,
  rawBody: Buffer,
  secret: string | Buffer
): HmacVerificationResult {
  // If the handler returned an error, still compute HMAC to prevent timing leaks
  if ('valid' in handlerResult) {
    const dummyHmac = crypto.createHmac(route.hmacAlgorithm, Buffer.alloc(32));
    dummyHmac.update(rawBody);
    dummyHmac.digest();
    return handlerResult;
  }

  const { payload, signature, encoding } = handlerResult;

  if (!isValidSignatureFormat(signature, encoding)) {
    return { valid: false, error: `Signature contains invalid characters for ${encoding} encoding` };
  }

  // Compute expected HMAC
  const hmac = crypto.createHmac(route.hmacAlgorithm, secret);
  hmac.update(payload);
  const expected = hmac.digest(encoding);

  if (safeCompare(signature, expected)) {
    return { valid: true };
  }
  return { valid: false, error: 'Invalid signature' };
}

/**
 * Verifies Svix mode with support for multiple v1 signatures (key rotation).
 * Tries all provided v1 signatures against the computed HMAC.
 */
function verifySvixMode(
  req: Request,
  route: WebhookRoute,
  rawBody: Buffer,
  secret: string | Buffer
): HmacVerificationResult {
  const handlerResult = handleSvixMode(req, route, rawBody);

  // If the handler returned an error, still compute HMAC to prevent timing leaks
  if ('valid' in handlerResult) {
    const dummyHmac = crypto.createHmac(route.hmacAlgorithm, Buffer.alloc(32));
    dummyHmac.update(rawBody);
    dummyHmac.digest();
    return handlerResult;
  }

  const { payload, signatures, encoding } = handlerResult;

  // Compute expected HMAC once
  const hmac = crypto.createHmac(route.hmacAlgorithm, secret);
  hmac.update(payload);
  const expected = hmac.digest(encoding);

  // Try all v1 signatures (Svix supports multiple for key rotation)
  for (const signature of signatures) {
    if (!isValidSignatureFormat(signature, encoding)) continue;
    if (safeCompare(signature, expected)) {
      return { valid: true };
    }
  }

  return { valid: false, error: 'Invalid signature' };
}
