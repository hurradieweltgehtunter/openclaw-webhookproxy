import type { Request, Response, NextFunction } from 'express';
import net from 'net';
import dns from 'dns/promises';
import { config } from '../config';

/**
 * Parsed CIDR range for efficient matching.
 */
interface CIDRRange {
  /** Network address as a 32-bit integer (IPv4) */
  network: number;
  /** Subnet mask as a 32-bit integer */
  mask: number;
}

/** Resolved allowlist: plain IPs and CIDR ranges */
let resolvedIPs: Set<string> = new Set();
let resolvedCIDRs: CIDRRange[] = [];
let initialized = false;

/**
 * Parses an IPv4 address to a 32-bit integer.
 */
function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

/**
 * Parses a CIDR notation string (e.g., "10.0.0.0/24") into a CIDRRange.
 * Returns null if the string is not valid CIDR.
 */
function parseCIDR(cidr: string): CIDRRange | null {
  const match = cidr.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/);
  if (!match) return null;

  const ip = match[1];
  const prefix = parseInt(match[2], 10);
  if (!net.isIPv4(ip) || prefix < 0 || prefix > 32) return null;

  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = ipv4ToInt(ip) & mask;

  return { network, mask };
}

/**
 * Checks if an IPv4 address falls within a CIDR range.
 */
function isInCIDR(ip: string, cidr: CIDRRange): boolean {
  return (ipv4ToInt(ip) & cidr.mask) === cidr.network;
}

/**
 * Initializes the host allowlist by resolving hostnames to IPs.
 * Called once at startup. Hostnames are resolved to all A/AAAA records.
 *
 * Supports: plain IPs, CIDR ranges (IPv4), and hostnames (resolved via DNS).
 */
export async function initializeHostAllowlist(): Promise<void> {
  if (!config.allowedManagementHosts || config.allowedManagementHosts.length === 0) {
    initialized = true;
    return;
  }

  const ips = new Set<string>();
  const cidrs: CIDRRange[] = [];

  for (const entry of config.allowedManagementHosts) {
    const trimmed = entry.trim();
    if (!trimmed) continue;

    // Check if it's a CIDR range
    const cidr = parseCIDR(trimmed);
    if (cidr) {
      cidrs.push(cidr);
      console.log(`[HostAllowlist] Added CIDR range: ${trimmed}`);
      continue;
    }

    // Check if it's already an IP
    if (net.isIPv4(trimmed) || net.isIPv6(trimmed)) {
      ips.add(trimmed);
      console.log(`[HostAllowlist] Added IP: ${trimmed}`);
      continue;
    }

    // It's a hostname — resolve via DNS
    try {
      const [ipv4Results, ipv6Results] = await Promise.allSettled([
        dns.resolve4(trimmed),
        dns.resolve6(trimmed),
      ]);

      let resolvedCount = 0;
      if (ipv4Results.status === 'fulfilled') {
        for (const ip of ipv4Results.value) {
          ips.add(ip);
          resolvedCount++;
        }
      }
      if (ipv6Results.status === 'fulfilled') {
        for (const ip of ipv6Results.value) {
          ips.add(ip);
          resolvedCount++;
        }
      }

      if (resolvedCount > 0) {
        console.log(`[HostAllowlist] Resolved "${trimmed}" to ${resolvedCount} address(es)`);
      } else {
        console.warn(`[HostAllowlist] WARNING: Could not resolve "${trimmed}" — no DNS results`);
      }
    } catch (err) {
      console.warn(`[HostAllowlist] WARNING: Failed to resolve "${trimmed}":`, err instanceof Error ? err.message : 'Unknown error');
    }
  }

  resolvedIPs = ips;
  resolvedCIDRs = cidrs;
  initialized = true;

  console.log(`[HostAllowlist] Allowlist active: ${ips.size} IP(s), ${cidrs.length} CIDR range(s)`);
}

/**
 * Middleware that restricts access to management API endpoints
 * based on the configured host allowlist.
 *
 * If ALLOWED_MANAGEMENT_HOSTS is not set, all hosts are allowed.
 * Runs before auth and rate limiting for early rejection.
 */
export function hostAllowlistGuard(req: Request, res: Response, next: NextFunction): void {
  // If no allowlist configured, allow all
  if (!config.allowedManagementHosts || config.allowedManagementHosts.length === 0) {
    next();
    return;
  }

  if (!initialized) {
    console.error('[HostAllowlist] Allowlist not initialized — rejecting request');
    res.status(503).json({ error: 'Service initializing' });
    return;
  }

  const clientIP = req.ip;

  if (!clientIP) {
    console.warn('[HostAllowlist] Request with no IP — denied');
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  // Normalize IPv6-mapped IPv4 (e.g., ::ffff:10.0.0.1 → 10.0.0.1)
  const normalizedIP = clientIP.replace(/^::ffff:/, '');

  // Check direct IP match
  if (resolvedIPs.has(normalizedIP)) {
    next();
    return;
  }

  // Check CIDR ranges (IPv4 only)
  if (net.isIPv4(normalizedIP)) {
    for (const cidr of resolvedCIDRs) {
      if (isInCIDR(normalizedIP, cidr)) {
        next();
        return;
      }
    }
  }

  // Also check the original IP in case normalization changed it
  if (normalizedIP !== clientIP && resolvedIPs.has(clientIP)) {
    next();
    return;
  }

  console.warn(`[HostAllowlist] Denied management API access from ${clientIP}`);
  res.status(403).json({ error: 'Forbidden' });
}
