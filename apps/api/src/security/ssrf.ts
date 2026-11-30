import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { DomainSchema } from '../schemas';

export class SsrfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfError';
  }
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inIpv4Cidr(ip: string, cidrBase: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(cidrBase) & mask);
}

const BLOCKED_IPV4_CIDRS: Array<[string, number]> = [
  ['0.0.0.0', 8],       // "This" network
  ['10.0.0.0', 8],      // Private RFC 1918
  ['100.64.0.0', 10],   // Carrier-grade NAT RFC 6598
  ['127.0.0.0', 8],     // Loopback
  ['169.254.0.0', 16],  // Link-local / Cloud metadata (169.254.169.254)
  ['172.16.0.0', 12],   // Private RFC 1918
  ['192.0.0.0', 24],    // IETF Protocol Assignments
  ['192.0.2.0', 24],    // TEST-NET-1
  ['192.168.0.0', 16],  // Private RFC 1918
  ['198.18.0.0', 15],   // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24],  // TEST-NET-3
  ['224.0.0.0', 4],     // Multicast
  ['240.0.0.0', 4]      // Reserved / Broadcast
];

export function isBlockedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  const version = isIP(normalized);

  if (version === 4) {
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(normalized, base, prefix));
  }

  if (version === 6) {
    // IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      if (isIP(mapped) === 4) {
        return isBlockedIp(mapped);
      }
    }

    // Loopback (::1), unspecified (::), link-local (fe80::/10), unique local (fc00::/7), multicast (ff00::/8)
    if (
      normalized === '::1' ||
      normalized === '::' ||
      normalized.startsWith('fe80:') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb') ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') ||
      normalized.startsWith('ff')
    ) {
      return true;
    }

    return false;
  }

  // Unknown IP format -> block by default
  return true;
}

export async function validateAndResolveDomain(rawDomain: string): Promise<{
  domain: string;
  resolvedIps: string[];
}> {
  const parsed = DomainSchema.safeParse(rawDomain);
  if (!parsed.success) {
    throw new SsrfError(parsed.error.issues[0]?.message ?? 'Dominio inválido');
  }

  const domain = parsed.data;

  // Explicitly block localhost-like names even before DNS
  if (domain === 'localhost' || domain.endsWith('.localhost') || domain.endsWith('.local')) {
    throw new SsrfError('Acceso denegado: dominio interno o reservado');
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookup(domain, { all: true });
  } catch {
    throw new SsrfError(`No se pudo resolver el dominio "${domain}" mediante DNS`);
  }

  if (!records || records.length === 0) {
    throw new SsrfError(`El dominio "${domain}" no devolvió direcciones IP`);
  }

  const resolvedIps = records.map((r) => r.address);
  for (const ip of resolvedIps) {
    if (isBlockedIp(ip)) {
      throw new SsrfError(
        `Bloqueo SSRF: el dominio "${domain}" resuelve a una IP privada o reservada (${ip})`
      );
    }
  }

  return { domain, resolvedIps };
}
