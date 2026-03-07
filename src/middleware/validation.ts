import type { Request, Response, NextFunction } from 'express';
import net from 'net';
import { config } from '../config';

/** Valid HTTP methods for webhook routes */
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const MAX_METHODS_COUNT = 5;

/** Max length for string fields */
const MAX_NAME_LENGTH = 128;
const MAX_DESCRIPTION_LENGTH = 512;
const MAX_PATH_LENGTH = 128;
const MAX_URL_LENGTH = 2048;
const MAX_HMAC_SECRET_LENGTH = 512;
const MAX_HMAC_HEADER_LENGTH = 128;
const MAX_HMAC_PREFIX_LENGTH = 64;

/** Valid HMAC algorithms */
const ALLOWED_HMAC_ALGORITHMS = new Set(['sha256', 'sha1']);

/** Valid HMAC encodings */
const ALLOWED_HMAC_ENCODINGS = new Set(['hex', 'base64']);

/** Valid HMAC payload modes */
const ALLOWED_HMAC_PAYLOAD_MODES = new Set(['raw', 'stripe', 'slack', 'svix', 'elevenlabs']);

/**
 * Reserved HTTP header names that must not be used as HMAC signature headers.
 * These are hop-by-hop or structurally significant headers that would conflict
 * with HTTP semantics or cause security issues if treated as signature sources.
 */
const RESERVED_HMAC_HEADERS = new Set([
  'host',
  'content-length',
  'content-type',
  'transfer-encoding',
  'connection',
  'upgrade',
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'te',
  'trailer',
]);

/** Path segment regex: alphanumeric, hyphens, underscores, slashes */
const PATH_REGEX = /^[a-zA-Z0-9\-_/]+$/;

/** Control character regex for log injection prevention */
const CONTROL_CHAR_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

/**
 * Blocked hostname suffixes for SSRF protection (domain-based).
 */
const BLOCKED_HOSTNAME_SUFFIXES = [
  '.internal',      // Railway internal services
  '.local',         // mDNS local
  '.localhost',     // localhost subdomains
];

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'metadata.google.internal',
]);

/**
 * Checks if an IPv4 address is in a private/reserved range.
 * Covers: loopback, private (RFC 1918), link-local, multicast, broadcast, etc.
 */
export function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) return true; // invalid = block

  const [a, b] = parts;

  return (
    a === 0 ||                           // 0.0.0.0/8 (current network)
    a === 10 ||                          // 10.0.0.0/8 (private)
    a === 127 ||                         // 127.0.0.0/8 (loopback)
    (a === 169 && b === 254) ||          // 169.254.0.0/16 (link-local / AWS metadata)
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 (private)
    (a === 192 && b === 168) ||          // 192.168.0.0/16 (private)
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 (CGN / shared)
    a >= 224                             // 224.0.0.0+ (multicast/reserved/broadcast)
  );
}

/**
 * Checks if an IPv6 address is private/reserved.
 * Handles: loopback (::1), link-local (fe80::), unique local (fc00::/7),
 * IPv4-mapped (::ffff:x.x.x.x), IPv4-compatible (::x.x.x.x),
 * 6to4 (2002::/16), and Teredo (2001:0000::/32).
 */
export function isPrivateIPv6(ip: string): boolean {
  // Normalize: remove brackets and convert to lowercase
  const normalized = ip.replace(/^\[|\]$/g, '').toLowerCase();

  // Loopback
  if (normalized === '::1' || normalized === '0000:0000:0000:0000:0000:0000:0000:0001') return true;

  // Unspecified
  if (normalized === '::' || normalized === '0000:0000:0000:0000:0000:0000:0000:0000') return true;

  // Link-local (fe80::/10)
  if (normalized.startsWith('fe80:') || normalized.startsWith('fe80')) return true;

  // Unique local (fc00::/7 -> fc00:: to fdff::)
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;

  // IPv4-mapped IPv6 (::ffff:x.x.x.x)
  const v4MappedMatch = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4MappedMatch) {
    return isPrivateIPv4(v4MappedMatch[1]);
  }

  // IPv4-mapped in hex form (::ffff:7f00:1 = 127.0.0.1)
  const v4HexMatch = normalized.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (v4HexMatch) {
    const high = parseInt(v4HexMatch[1], 16);
    const low = parseInt(v4HexMatch[2], 16);
    const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
    return isPrivateIPv4(ipv4);
  }

  // IPv4-compatible (deprecated but still works): ::x.x.x.x
  const v4CompatMatch = normalized.match(/^::(\d+\.\d+\.\d+\.\d+)$/);
  if (v4CompatMatch) {
    return isPrivateIPv4(v4CompatMatch[1]);
  }

  // Expanded form: 0:0:0:0:0:ffff:HHHH:HHHH or 0:0:0:0:0:0:HHHH:HHHH
  const expanded = expandIPv6(normalized);
  if (expanded) {
    // Check expanded IPv4-mapped: 0000:0000:0000:0000:0000:ffff:HHHH:HHHH
    const expandedV4MappedMatch = expanded.match(/^0000:0000:0000:0000:0000:ffff:([0-9a-f]{4}):([0-9a-f]{4})$/);
    if (expandedV4MappedMatch) {
      const high = parseInt(expandedV4MappedMatch[1], 16);
      const low = parseInt(expandedV4MappedMatch[2], 16);
      const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      return isPrivateIPv4(ipv4);
    }

    // Check expanded IPv4-compatible: 0000:0000:0000:0000:0000:0000:HHHH:HHHH
    const expandedV4CompatMatch = expanded.match(/^0000:0000:0000:0000:0000:0000:([0-9a-f]{4}):([0-9a-f]{4})$/);
    if (expandedV4CompatMatch) {
      const high = parseInt(expandedV4CompatMatch[1], 16);
      const low = parseInt(expandedV4CompatMatch[2], 16);
      const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      return isPrivateIPv4(ipv4);
    }

    // 6to4 addresses (2002::/16): embeds IPv4 in bytes 3-6
    // e.g., 2002:7f00:0001:: embeds 127.0.0.1
    if (expanded.startsWith('2002:')) {
      const groups = expanded.split(':');
      const high = parseInt(groups[1], 16);
      const low = parseInt(groups[2], 16);
      const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      return isPrivateIPv4(ipv4);
    }

    // Teredo addresses (2001:0000::/32): embeds IPv4 in last 32 bits (inverted)
    // e.g., 2001:0000:...:HHHH:HHHH where IPv4 = ~last32bits
    if (expanded.startsWith('2001:0000:')) {
      const groups = expanded.split(':');
      const high = parseInt(groups[6], 16) ^ 0xffff;
      const low = parseInt(groups[7], 16) ^ 0xffff;
      const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      return isPrivateIPv4(ipv4);
    }
  }

  return false;
}

/**
 * Expands an IPv6 address to its full 8-group form.
 * Returns null if the address cannot be expanded.
 */
function expandIPv6(ip: string): string | null {
  try {
    // Handle :: expansion
    let parts: string[];
    if (ip.includes('::')) {
      const [left, right] = ip.split('::');
      const leftParts = left ? left.split(':') : [];
      const rightParts = right ? right.split(':') : [];
      const missing = 8 - leftParts.length - rightParts.length;
      if (missing < 0) return null;
      parts = [...leftParts, ...Array(missing).fill('0'), ...rightParts];
    } else {
      parts = ip.split(':');
    }

    if (parts.length !== 8) return null;

    return parts.map((p) => p.padStart(4, '0')).join(':');
  } catch {
    return null;
  }
}

/**
 * Validates a resolved IP address against private/reserved ranges.
 * Used both at route creation time and at fetch time (DNS rebinding protection).
 *
 * @returns Error message if the IP is private/reserved, or null if safe
 */
export function validateResolvedIP(ip: string): string | null {
  const bareIP = ip.replace(/^\[|\]$/g, '');

  if (net.isIPv4(bareIP)) {
    if (isPrivateIPv4(bareIP)) {
      return 'Resolved IP address is not allowed (private/internal addresses are blocked)';
    }
  } else if (net.isIPv6(bareIP)) {
    if (isPrivateIPv6(bareIP)) {
      return 'Resolved IP address is not allowed (private/internal addresses are blocked)';
    }
  }

  return null;
}

/**
 * Validates a targetUrl for SSRF protection.
 * Parses with URL constructor, enforces HTTPS, blocks private/internal hosts.
 * Uses proper IP parsing to handle all encoding tricks (octal, decimal, hex, IPv6 mapped).
 *
 * @returns Array of error messages (empty if valid)
 */
function validateTargetUrl(targetUrl: string): string[] {
  const errors: string[] = [];

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    errors.push('targetUrl must be a valid URL');
    return errors;
  }

  const hostname = parsed.hostname;
  const bareHostname = hostname.replace(/^\[|\]$/g, '').toLowerCase();

  // Check if hostname is in the allowed internal targets list.
  // These bypass HTTPS and private domain checks for Railway internal networking.
  const isAllowedInternal = config.allowedInternalTargets.includes(bareHostname);

  if (isAllowedInternal) {
    // For allowed internal targets, only enforce: valid URL, no credentials, no fragments.
    // HTTP is permitted (Railway internal network does not support TLS).
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      errors.push('targetUrl must use HTTP or HTTPS protocol');
    }
    if (parsed.username || parsed.password) {
      errors.push('targetUrl must not contain credentials');
    }
    if (parsed.hash) {
      errors.push('targetUrl must not contain a fragment');
    }
    return errors;
  }

  // Standard SSRF validation for external targets
  if (parsed.protocol !== 'https:') {
    errors.push('targetUrl must use HTTPS protocol');
  }

  if (parsed.username || parsed.password) {
    errors.push('targetUrl must not contain credentials');
  }

  if (parsed.hash) {
    errors.push('targetUrl must not contain a fragment');
  }

  // Check blocked exact hostnames
  if (BLOCKED_HOSTNAMES.has(bareHostname)) {
    errors.push('targetUrl hostname is not allowed (private/internal addresses are blocked)');
    return errors;
  }

  // Check blocked hostname suffixes
  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (bareHostname.endsWith(suffix)) {
      errors.push('targetUrl hostname is not allowed (private/internal addresses are blocked)');
      return errors;
    }
  }

  // Check if hostname is an IP address (v4 or v6) and validate against private ranges.
  if (net.isIPv4(bareHostname)) {
    if (isPrivateIPv4(bareHostname)) {
      errors.push('targetUrl hostname is not allowed (private/internal addresses are blocked)');
    }
  } else if (net.isIPv6(bareHostname)) {
    if (isPrivateIPv6(bareHostname)) {
      errors.push('targetUrl hostname is not allowed (private/internal addresses are blocked)');
    }
  } else {
    // It's a domain name — URL parser already normalized it.
    // Check for numeric-only hostnames that could be decimal IP representations.
    // e.g., "2130706433" = 127.0.0.1. Node's fetch resolves these.
    if (/^\d+$/.test(bareHostname)) {
      errors.push('targetUrl hostname must be a valid domain name or IP address');
    }
  }

  return errors;
}

/**
 * Validates string fields for control characters (log injection prevention).
 */
function hasControlChars(value: string): boolean {
  return CONTROL_CHAR_REGEX.test(value);
}

/**
 * Validates HMAC configuration fields from the request body.
 * Returns an array of error messages (empty if valid).
 */
function validateHmacFields(body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const { hmacSecret, hmacHeader, hmacAlgorithm, hmacEncoding, hmacPrefix } = body;

  if (hmacSecret !== undefined && hmacSecret !== null) {
    if (typeof hmacSecret !== 'string') {
      errors.push('hmacSecret must be a string or null');
    } else if (hmacSecret.length === 0) {
      errors.push('hmacSecret must not be empty (use null to disable)');
    } else if (hmacSecret.length > MAX_HMAC_SECRET_LENGTH) {
      errors.push(`hmacSecret must be at most ${MAX_HMAC_SECRET_LENGTH} characters`);
    } else if (hasControlChars(hmacSecret)) {
      errors.push('hmacSecret must not contain control characters');
    }
  }

  if (hmacHeader !== undefined) {
    if (typeof hmacHeader !== 'string' || hmacHeader.trim().length === 0) {
      errors.push('hmacHeader must be a non-empty string');
    } else if (hmacHeader.length > MAX_HMAC_HEADER_LENGTH) {
      errors.push(`hmacHeader must be at most ${MAX_HMAC_HEADER_LENGTH} characters`);
    } else if (!/^[a-zA-Z0-9\-]+$/.test(hmacHeader)) {
      errors.push('hmacHeader must only contain alphanumeric characters and hyphens');
    } else if (RESERVED_HMAC_HEADERS.has(hmacHeader.toLowerCase())) {
      errors.push(`hmacHeader "${hmacHeader}" is a reserved HTTP header and cannot be used as a signature header`);
    }
  }

  if (hmacAlgorithm !== undefined) {
    if (typeof hmacAlgorithm !== 'string' || !ALLOWED_HMAC_ALGORITHMS.has(hmacAlgorithm)) {
      errors.push(`hmacAlgorithm must be one of: ${Array.from(ALLOWED_HMAC_ALGORITHMS).join(', ')}`);
    }
  }

  if (hmacEncoding !== undefined) {
    if (typeof hmacEncoding !== 'string' || !ALLOWED_HMAC_ENCODINGS.has(hmacEncoding)) {
      errors.push(`hmacEncoding must be one of: ${Array.from(ALLOWED_HMAC_ENCODINGS).join(', ')}`);
    }
  }

  if (hmacPrefix !== undefined) {
    if (typeof hmacPrefix !== 'string') {
      errors.push('hmacPrefix must be a string (use "" for no prefix)');
    } else if (hmacPrefix.length > MAX_HMAC_PREFIX_LENGTH) {
      errors.push(`hmacPrefix must be at most ${MAX_HMAC_PREFIX_LENGTH} characters`);
    }
  }

  if (body.hmacPayloadMode !== undefined) {
    if (typeof body.hmacPayloadMode !== 'string' || !ALLOWED_HMAC_PAYLOAD_MODES.has(body.hmacPayloadMode)) {
      errors.push(`hmacPayloadMode must be one of: ${Array.from(ALLOWED_HMAC_PAYLOAD_MODES).join(', ')}`);
    }
  }

  // Warn on non-standard algorithm/encoding combinations for specific provider modes.
  // These won't reject the request but surface warnings so the caller can correct mistakes.
  const mode = body.hmacPayloadMode as string | undefined;
  const algo = body.hmacAlgorithm as string | undefined;
  const enc = body.hmacEncoding as string | undefined;
  if (mode === 'stripe' || mode === 'slack' || mode === 'elevenlabs') {
    if (algo && algo !== 'sha256') {
      errors.push(`hmacAlgorithm "${algo}" is not compatible with "${mode}" mode (must be "sha256")`);
    }
    if (enc && enc !== 'hex') {
      errors.push(`hmacEncoding "${enc}" is not compatible with "${mode}" mode (must be "hex")`);
    }
  }
  if (mode === 'svix') {
    if (algo && algo !== 'sha256') {
      errors.push(`hmacAlgorithm "${algo}" is not compatible with "svix" mode (must be "sha256")`);
    }
    if (enc && enc !== 'base64') {
      errors.push(`hmacEncoding "${enc}" is not compatible with "svix" mode (must be "base64")`);
    }
  }

  return errors;
}

/**
 * Sanitizes request body to only include known fields.
 * Prevents prototype pollution via __proto__, constructor, etc.
 */
function sanitizeBody<T extends Record<string, unknown>>(body: Record<string, unknown>, allowedKeys: string[]): T {
  const clean = Object.create(null) as T;
  for (const key of allowedKeys) {
    if (key in body) {
      (clean as Record<string, unknown>)[key] = body[key];
    }
  }
  return clean;
}

/**
 * Validates the create route request body.
 */
export function validateCreateRoute(req: Request, res: Response, next: NextFunction): void {
  const errors: string[] = [];
  const body = req.body || {};
  const { name, path, targetUrl, methods, description } = body;

  if (!name || typeof name !== 'string' || name.trim().length === 0) {
    errors.push('name is required and must be a non-empty string');
  } else if (name.length > MAX_NAME_LENGTH) {
    errors.push(`name must be at most ${MAX_NAME_LENGTH} characters`);
  } else if (hasControlChars(name)) {
    errors.push('name must not contain control characters');
  }

  if (!path || typeof path !== 'string' || path.trim().length === 0) {
    errors.push('path is required and must be a non-empty string');
  } else if (path.length > MAX_PATH_LENGTH) {
    errors.push(`path must be at most ${MAX_PATH_LENGTH} characters`);
  } else if (!PATH_REGEX.test(path.trim())) {
    errors.push('path must only contain alphanumeric characters, hyphens, underscores, and slashes');
  }

  if (!targetUrl || typeof targetUrl !== 'string') {
    errors.push('targetUrl is required and must be a string');
  } else if (targetUrl.length > MAX_URL_LENGTH) {
    errors.push(`targetUrl must be at most ${MAX_URL_LENGTH} characters`);
  } else {
    errors.push(...validateTargetUrl(targetUrl));
  }

  if (methods !== undefined) {
    if (!Array.isArray(methods)) {
      errors.push('methods must be an array of HTTP method strings');
    } else if (methods.length > MAX_METHODS_COUNT) {
      errors.push(`methods array must have at most ${MAX_METHODS_COUNT} entries`);
    } else {
      for (const m of methods) {
        if (typeof m !== 'string' || !ALLOWED_METHODS.has(m.toUpperCase())) {
          errors.push(`Invalid method: "${m}". Allowed: ${Array.from(ALLOWED_METHODS).join(', ')}`);
          break;
        }
      }
    }
  }

  if (description !== undefined && typeof description !== 'string') {
    errors.push('description must be a string');
  } else if (description && description.length > MAX_DESCRIPTION_LENGTH) {
    errors.push(`description must be at most ${MAX_DESCRIPTION_LENGTH} characters`);
  } else if (description && hasControlChars(description)) {
    errors.push('description must not contain control characters');
  }

  // Validate HMAC fields
  errors.push(...validateHmacFields(body));

  if (errors.length > 0) {
    res.status(400).json({ error: 'Validation failed', details: errors });
    return;
  }

  // Sanitize body to prevent prototype pollution
  req.body = sanitizeBody(body, ['name', 'path', 'targetUrl', 'methods', 'description', 'hmacSecret', 'hmacHeader', 'hmacAlgorithm', 'hmacEncoding', 'hmacPrefix', 'hmacPayloadMode']);
  next();
}

/**
 * Validates the update route request body.
 */
export function validateUpdateRoute(req: Request, res: Response, next: NextFunction): void {
  const errors: string[] = [];
  const body = req.body || {};
  const { name, path, targetUrl, methods, description, active } = body;

  if (name !== undefined) {
    if (typeof name !== 'string' || name.trim().length === 0) {
      errors.push('name must be a non-empty string');
    } else if (name.length > MAX_NAME_LENGTH) {
      errors.push(`name must be at most ${MAX_NAME_LENGTH} characters`);
    } else if (hasControlChars(name)) {
      errors.push('name must not contain control characters');
    }
  }

  if (path !== undefined) {
    if (typeof path !== 'string' || path.trim().length === 0) {
      errors.push('path must be a non-empty string');
    } else if (path.length > MAX_PATH_LENGTH) {
      errors.push(`path must be at most ${MAX_PATH_LENGTH} characters`);
    } else if (!PATH_REGEX.test(path.trim())) {
      errors.push('path must only contain alphanumeric characters, hyphens, underscores, and slashes');
    }
  }

  if (targetUrl !== undefined) {
    if (typeof targetUrl !== 'string') {
      errors.push('targetUrl must be a string');
    } else if (targetUrl.length > MAX_URL_LENGTH) {
      errors.push(`targetUrl must be at most ${MAX_URL_LENGTH} characters`);
    } else {
      errors.push(...validateTargetUrl(targetUrl));
    }
  }

  if (methods !== undefined) {
    if (!Array.isArray(methods)) {
      errors.push('methods must be an array of HTTP method strings');
    } else if (methods.length > MAX_METHODS_COUNT) {
      errors.push(`methods array must have at most ${MAX_METHODS_COUNT} entries`);
    } else {
      for (const m of methods) {
        if (typeof m !== 'string' || !ALLOWED_METHODS.has(m.toUpperCase())) {
          errors.push(`Invalid method: "${m}". Allowed: ${Array.from(ALLOWED_METHODS).join(', ')}`);
          break;
        }
      }
    }
  }

  if (description !== undefined && typeof description !== 'string') {
    errors.push('description must be a string');
  } else if (description && description.length > MAX_DESCRIPTION_LENGTH) {
    errors.push(`description must be at most ${MAX_DESCRIPTION_LENGTH} characters`);
  } else if (description && hasControlChars(description)) {
    errors.push('description must not contain control characters');
  }

  if (active !== undefined && typeof active !== 'boolean') {
    errors.push('active must be a boolean');
  }

  // Validate HMAC fields
  errors.push(...validateHmacFields(body));

  // Ensure at least one field is being updated
  const { hmacSecret, hmacHeader, hmacAlgorithm, hmacEncoding, hmacPrefix, hmacPayloadMode } = body;
  const hasUpdate = [name, path, targetUrl, methods, description, active, hmacSecret, hmacHeader, hmacAlgorithm, hmacEncoding, hmacPrefix, hmacPayloadMode].some((v) => v !== undefined);
  if (!hasUpdate) {
    errors.push('At least one field must be provided for update');
  }

  if (errors.length > 0) {
    res.status(400).json({ error: 'Validation failed', details: errors });
    return;
  }

  // Sanitize body to prevent prototype pollution
  req.body = sanitizeBody(body, ['name', 'path', 'targetUrl', 'methods', 'description', 'active', 'hmacSecret', 'hmacHeader', 'hmacAlgorithm', 'hmacEncoding', 'hmacPrefix', 'hmacPayloadMode']);
  next();
}
