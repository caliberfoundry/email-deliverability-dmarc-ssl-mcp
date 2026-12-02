import dns from 'node:dns/promises';
import net from 'node:net';

export class UnsafeDomainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeDomainError';
  }
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback, link-local, or RFC 6890 reserved range.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, '').split('%')[0];
  const family = net.isIP(ip);
  if (family === 4) {
    const octets = ip.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && ((b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99) || b === 168)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('::ffff:')) return isPrivateOrReservedIp(lower.slice(7));
    if (/^(fe[89ab]|fc|fd|ff)/.test(lower)) return true;
    return false;
  }
  return true;
}

/**
 * Normalizes a domain or URL input and validates it against SSRF / private IP rules.
 */
export async function assertSafePublicDomain(rawInput: string, allowPrivate = false): Promise<string> {
  const trimmed = rawInput.trim().toLowerCase();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let host: string;
  try {
    host = new URL(withScheme).hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  } catch {
    throw new UnsafeDomainError(`Invalid domain syntax: ${rawInput}`);
  }
  if (!host || !host.includes('.')) {
    if (!allowPrivate) throw new UnsafeDomainError(`Blocked bare/internal hostname: ${host || rawInput}`);
    return host;
  }
  if (!allowPrivate && (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local'))) {
    throw new UnsafeDomainError(`Blocked internal hostname: ${host}`);
  }
  if (net.isIP(host)) {
    if (!allowPrivate && isPrivateOrReservedIp(host)) throw new UnsafeDomainError(`Blocked private IP: ${host}`);
    return host;
  }
  if (allowPrivate) return host;
  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (records.length === 0) throw new UnsafeDomainError(`DNS lookup failed for ${host}`);
  for (const r of records) {
    if (isPrivateOrReservedIp(r.address)) {
      throw new UnsafeDomainError(`Hostname ${host} resolved to private IP ${r.address}`);
    }
  }
  return host;
}
