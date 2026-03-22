import type { Request, Response, NextFunction } from 'express';
import net from 'net';
import dns from 'dns/promises';
import { config } from '../config';
import { createLogger } from '../services/logger';

const logger = createLogger('HostAllowlist');

/** Default interval for periodic DNS re-resolution (60 seconds). */
const DEFAULT_DNS_REFRESH_INTERVAL_MS = 60_000;

/**
 * CIDR entry parsed from the allowlist configuration.
 * Stored separately so static CIDRs are not re-parsed on every refresh.
 */
interface CIDREntry {
  /** Original string from config (e.g., "10.0.0.0/8" or "fd12::/16"). */
  raw: string;
  /** Network address portion. */
  address: string;
  /** Prefix length. */
  prefix: number;
  /** IP family: "ipv4" or "ipv6". */
  type: 'ipv4' | 'ipv6';
}

/** Hostnames that need periodic re-resolution. */
let hostnameEntries: string[] = [];
/** Static CIDR entries parsed once at init. */
let cidrEntries: CIDREntry[] = [];
/** Static plain IPs parsed once at init. */
let staticIPs: Set<string> = new Set();

/** Current resolved state — swapped atomically on each refresh. */
let resolvedIPs: Set<string> = new Set();
let blockList: net.BlockList = new net.BlockList();
let initialized = false;
let refreshTimer: ReturnType<typeof setInterval> | null = null;

/**
 * Parses an IPv4 or IPv6 CIDR notation string (e.g., "10.0.0.0/24", "fd12::/16").
 * Returns null if the string is not valid CIDR.
 */
function parseCIDR(cidr: string): CIDREntry | null {
  const match = cidr.match(/^(.+)\/(\d+)$/);
  if (!match) return null;

  const address = match[1];
  const prefix = parseInt(match[2], 10);

  if (net.isIPv4(address) && prefix >= 0 && prefix <= 32) {
    return { raw: cidr, address, prefix, type: 'ipv4' };
  }

  // Strip brackets for IPv6 (e.g., [fd12::]/16 → fd12::)
  const v6Addr = address.replace(/^\[|\]$/g, '');
  if (net.isIPv6(v6Addr) && prefix >= 0 && prefix <= 128) {
    return { raw: cidr, address: v6Addr, prefix, type: 'ipv6' };
  }

  return null;
}

/**
 * Resolves all hostnames and builds a fresh BlockList + IP set.
 * Called at startup and periodically thereafter.
 */
async function refreshAllowlist(): Promise<void> {
  const ips = new Set<string>(staticIPs);
  const bl = new net.BlockList();

  // Add static CIDRs to the new BlockList
  for (const cidr of cidrEntries) {
    bl.addSubnet(cidr.address, cidr.prefix, cidr.type);
  }

  // Re-resolve hostnames
  for (const hostname of hostnameEntries) {
    try {
      const [ipv4Results, ipv6Results] = await Promise.allSettled([
        dns.resolve4(hostname),
        dns.resolve6(hostname),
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
        logger.info('Resolved hostname', { hostname, addressCount: resolvedCount });
      } else {
        logger.warn('Could not resolve hostname, no DNS results', { hostname });
      }
    } catch (err) {
      logger.warn('Failed to resolve hostname', {
        hostname,
        error: err instanceof Error ? err.message : 'Unknown error',
      });
    }
  }

  // Atomic swap
  resolvedIPs = ips;
  blockList = bl;
}

/**
 * Initializes the host allowlist by parsing config entries and resolving hostnames.
 * Starts a periodic DNS refresh timer for hostname entries.
 *
 * Supports: plain IPs (IPv4/IPv6), CIDR ranges (IPv4/IPv6), and hostnames (resolved via DNS).
 */
export async function initializeHostAllowlist(): Promise<void> {
  if (!config.allowedManagementHosts || config.allowedManagementHosts.length === 0) {
    initialized = true;
    return;
  }

  const hostnames: string[] = [];
  const cidrs: CIDREntry[] = [];
  const ips = new Set<string>();

  for (const entry of config.allowedManagementHosts) {
    const trimmed = entry.trim();
    if (!trimmed) continue;

    // Check if it's a CIDR range (IPv4 or IPv6)
    const cidr = parseCIDR(trimmed);
    if (cidr) {
      cidrs.push(cidr);
      logger.info('Added CIDR range', { cidr: trimmed, type: cidr.type });
      continue;
    }

    // Check if it's already a plain IP
    if (net.isIPv4(trimmed) || net.isIPv6(trimmed)) {
      ips.add(trimmed);
      logger.info('Added IP', { ip: trimmed });
      continue;
    }

    // It's a hostname — will be resolved now and periodically
    hostnames.push(trimmed);
  }

  // Store parsed state for periodic refresh
  hostnameEntries = hostnames;
  cidrEntries = cidrs;
  staticIPs = ips;

  // Initial resolution
  await refreshAllowlist();
  initialized = true;

  logger.info('Allowlist active', {
    ipCount: resolvedIPs.size,
    cidrCount: cidrs.length,
    hostnameCount: hostnames.length,
  });

  // Start periodic DNS refresh if there are hostnames to resolve
  if (hostnames.length > 0) {
    const intervalMs = Number(process.env.DNS_REFRESH_INTERVAL_MS) || DEFAULT_DNS_REFRESH_INTERVAL_MS;
    refreshTimer = setInterval(() => {
      refreshAllowlist().catch((err) => {
        logger.warn('DNS refresh failed', {
          error: err instanceof Error ? err.message : 'Unknown error',
        });
      });
    }, intervalMs);
    // Allow the process to exit even if the timer is still active
    refreshTimer.unref();
    logger.info('DNS refresh timer started', { intervalMs });
  }
}

/**
 * Stops the periodic DNS refresh timer.
 * Useful for graceful shutdown and testing.
 */
export function stopHostAllowlistRefresh(): void {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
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
    logger.error('Allowlist not initialized, rejecting request');
    res.status(503).json({ error: 'Service initializing' });
    return;
  }

  const clientIP = req.ip;

  if (!clientIP) {
    logger.warn('Request with no IP, denied');
    res.status(403).json({ error: 'Forbidden' });
    return;
  }

  // Normalize IPv6-mapped IPv4 (e.g., ::ffff:10.0.0.1 → 10.0.0.1)
  const normalizedIP = clientIP.replace(/^::ffff:/, '');

  // Check direct IP match (resolved hostnames + static IPs)
  if (resolvedIPs.has(normalizedIP)) {
    next();
    return;
  }

  // Check CIDR ranges via BlockList (supports both IPv4 and IPv6)
  if (blockList.check(normalizedIP)) {
    next();
    return;
  }

  // Also check the original IP in case normalization changed it
  if (normalizedIP !== clientIP) {
    if (resolvedIPs.has(clientIP) || blockList.check(clientIP)) {
      next();
      return;
    }
  }

  logger.warn('Denied management API access', { ip: clientIP });
  res.status(403).json({ error: 'Forbidden' });
}
