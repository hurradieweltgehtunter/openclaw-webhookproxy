import crypto from 'crypto';
import type { Request } from 'express';
import type { WebhookRoute } from '../types';

/** Regex for validating hex-encoded signatures */
const HEX_REGEX = /^[0-9a-fA-F]+$/;

/** Regex for validating base64-encoded signatures */
const BASE64_REGEX = /^[A-Za-z0-9+/=]+$/;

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
function isValidSignatureFormat(signature: string, encoding: 'hex' | 'base64'): boolean {
  if (signature.length === 0) return false;
  return encoding === 'hex' ? HEX_REGEX.test(signature) : BASE64_REGEX.test(signature);
}

/**
 * Verifies the HMAC signature of an incoming webhook request against
 * the route's configured HMAC settings.
 *
 * Security properties:
 * - Uses crypto.timingSafeEqual for constant-time comparison (prevents timing attacks)
 * - Always computes the HMAC even when the header is missing (prevents timing-based
 *   route discovery via early-vs-late rejection)
 * - Validates signature encoding format before comparison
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
  // Always compute the HMAC regardless of header presence to prevent timing attacks.
  const rawBody = getRawBody(req);
  if (!rawBody) {
    return { valid: false, error: 'Unable to read request body for HMAC verification' };
  }

  // Compute expected HMAC (always, even if header is missing — constant-time principle)
  const hmac = crypto.createHmac(route.hmacAlgorithm, route.hmacSecret);
  hmac.update(rawBody);
  const expected = hmac.digest(route.hmacEncoding);

  // Extract the signature from the configured header
  const headerValue = req.headers[route.hmacHeader];
  if (!headerValue || typeof headerValue !== 'string') {
    return { valid: false, error: `Missing or invalid signature header: ${route.hmacHeader}` };
  }

  // Strip prefix from the header value (e.g., "sha256=" from "sha256=abc123...")
  let signature = headerValue;
  if (route.hmacPrefix) {
    if (!signature.startsWith(route.hmacPrefix)) {
      return { valid: false, error: 'Signature header does not match expected prefix format' };
    }
    signature = signature.slice(route.hmacPrefix.length);
  }

  // Validate that the signature contains only valid characters for the encoding
  if (!isValidSignatureFormat(signature, route.hmacEncoding)) {
    return { valid: false, error: `Signature contains invalid characters for ${route.hmacEncoding} encoding` };
  }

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
