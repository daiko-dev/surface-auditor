import type { LookupAddress, LookupOptions } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { isIP, type LookupFunction } from 'node:net';
import { DomainSchema } from '../schemas';

export type SsrfErrorCode = 'SSRF_BLOCKED' | 'DNS_RESOLUTION_FAILED';

export class SsrfError extends Error {
  readonly code: SsrfErrorCode;

  constructor(message: string, code: SsrfErrorCode = 'SSRF_BLOCKED') {
    super(message);
    this.name = 'SsrfError';
    this.code = code;
  }
}

export interface LookupAddressRecord {
  address: string;
  family: number;
}

export type AsyncDnsLookup = (
  hostname: string,
  options: { all: true }
) => Promise<LookupAddressRecord[]>;

export interface PinnedLookupFunction {
  (
    hostname: string,
    options: LookupOptions | number,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number
    ) => void
  ): void;
  (
    hostname: string,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number
    ) => void
  ): void;
}

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const DNS_LOOKUP_TIMEOUT_MS = 5000;

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function uint32ToIpv4(num: number): string {
  return [(num >>> 24) & 0xff, (num >>> 16) & 0xff, (num >>> 8) & 0xff, num & 0xff].join('.');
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
  ['169.254.0.0', 16],  // Link-local / Cloud metadata
  ['172.16.0.0', 12],   // Private RFC 1918
  ['192.0.0.0', 24],    // IETF Protocol Assignments
  ['192.0.2.0', 24],    // TEST-NET-1
  ['192.88.99.0', 24],  // Deprecated 6to4 relay anycast (RFC 7526)
  ['192.168.0.0', 16],  // Private RFC 1918
  ['198.18.0.0', 15],   // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24],  // TEST-NET-3
  ['224.0.0.0', 4],     // Multicast
  ['240.0.0.0', 4]      // Reserved / Broadcast
];

function parseIpv6SegmentGroup(side: string, allowTrailingIpv4: boolean): number[] | null {
  if (side === '') return [];
  const tokens = side.split(':');
  const groups: number[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.includes('.')) {
      if (!allowTrailingIpv4 || i !== tokens.length - 1 || isIP(tok) !== 4) {
        return null;
      }
      const octets = tok.split('.').map(Number);
      groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      continue;
    }

    if (!/^[0-9a-f]{1,4}$/.test(tok)) {
      return null;
    }
    groups.push(Number.parseInt(tok, 16));
  }

  return groups;
}

function parseIpv6ToBigInt(rawIp: string): bigint | null {
  let addr = rawIp.trim().toLowerCase();
  if (!addr) return null;

  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    const zone = addr.slice(zoneIdx + 1);
    if (!zone || zone.includes('%')) return null;
    addr = addr.slice(0, zoneIdx);
  }

  if (isIP(addr) !== 6) return null;

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  let fullGroups: number[];
  if (halves.length === 1) {
    const parsed = parseIpv6SegmentGroup(halves[0], true);
    if (!parsed || parsed.length !== 8) return null;
    fullGroups = parsed;
  } else {
    if (halves[0].includes('.')) return null;
    const left = parseIpv6SegmentGroup(halves[0], false);
    const right = parseIpv6SegmentGroup(halves[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    fullGroups = [...left, ...Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const group of fullGroups) {
    acc = (acc << 16n) | BigInt(group);
  }
  return acc;
}

const BLOCKED_IPV6_CIDR_DEFS: Array<[string, number]> = [
  ['::', 128],           // Unspecified
  ['::1', 128],          // Loopback
  ['::', 96],            // Deprecated IPv4-compatible
  ['::ffff:0:0', 96],    // IPv4-mapped IPv6
  ['::ffff:0:0:0', 96],  // IPv4-translated SIIT
  ['64:ff9b::', 96],     // NAT64 well-known prefix
  ['64:ff9b:1::', 48],   // NAT64 local-use prefix
  ['100::', 64],         // Discard-only
  ['2001::', 32],        // Teredo
  ['2001:2::', 48],      // Benchmarking
  ['2001:db8::', 32],    // Documentation
  ['2002::', 16],        // 6to4
  ['fc00::', 7],         // Unique local (ULA)
  ['fe80::', 10],        // Link-local
  ['fec0::', 10],        // Deprecated site-local
  ['ff00::', 8]          // Multicast
];

const BLOCKED_IPV6_CIDRS: Array<{ base: bigint; prefixLen: number }> = BLOCKED_IPV6_CIDR_DEFS.map(
  ([cidrBase, prefixLen]) => {
    const base = parseIpv6ToBigInt(cidrBase);
    if (base === null) {
      throw new Error(`Invalid static IPv6 CIDR base: ${cidrBase}`);
    }
    return { base, prefixLen };
  }
);

function inIpv6Cidr(ip: bigint, base: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen);
  return ip >> shift === base >> shift;
}

const IPV4_MAPPED_PREFIX = parseIpv6ToBigInt('::ffff:0:0')!;
const IPV4_TRANSLATED_PREFIX = parseIpv6ToBigInt('::ffff:0:0:0')!;
const SIX_TO_FOUR_PREFIX = parseIpv6ToBigInt('2002::')!;

export function isBlockedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  const bare = normalized.includes('%') ? normalized.slice(0, normalized.indexOf('%')) : normalized;
  const version = isIP(bare);

  if (version === 4) {
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(bare, base, prefix));
  }

  if (version === 6 || isIP(normalized) === 6) {
    const v6 = parseIpv6ToBigInt(normalized);
    if (v6 === null) {
      return true;
    }

    if (
      inIpv6Cidr(v6, IPV4_MAPPED_PREFIX, 96) ||
      inIpv6Cidr(v6, IPV4_TRANSLATED_PREFIX, 96)
    ) {
      const embeddedV4 = uint32ToIpv4(Number(v6 & 0xffffffffn) >>> 0);
      if (isBlockedIp(embeddedV4)) return true;
    }

    if (inIpv6Cidr(v6, SIX_TO_FOUR_PREFIX, 16)) {
      const embeddedV4 = uint32ToIpv4(Number((v6 >> 80n) & 0xffffffffn) >>> 0);
      if (isBlockedIp(embeddedV4)) return true;
    }

    return BLOCKED_IPV6_CIDRS.some(({ base, prefixLen }) => inIpv6Cidr(v6, base, prefixLen));
  }

  // Fail closed on unrecognized IP strings
  return true;
}

const RESERVED_HOST_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'localdomain',
  'arpa',
  'home.arpa',
  'intranet',
  'corp',
  'lan',
  'onion',
  'invalid'
];

export function isBlockedHostname(hostname: string): boolean {
  if (CONTROL_CHARS_RE.test(hostname)) return false;
  const normalized = hostname.trim().toLowerCase().replace(/\.+$/, '');
  if (!normalized || normalized.includes('/') || normalized.includes(':')) {
    return false;
  }
  return RESERVED_HOST_SUFFIXES.some(
    (suffix) => normalized === suffix || normalized.endsWith(`.${suffix}`)
  );
}

async function resolveWithTimeout(
  domain: string,
  lookupFn: AsyncDnsLookup,
  timeoutMs: number
): Promise<LookupAddressRecord[]> {
  const safeLookup = lookupFn(domain, { all: true }).then(
    (records) => ({ ok: true as const, records }),
    (error: unknown) => ({ ok: false as const, error })
  );

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<{ ok: false; error: Error }>((resolve) => {
    timer = setTimeout(() => resolve({ ok: false, error: new Error('DNS_TIMEOUT') }), timeoutMs);
  });

  try {
    const res = await Promise.race([safeLookup, timeoutPromise]);
    if (!res.ok) {
      throw res.error;
    }
    return res.records;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export async function validateAndResolveDomain(
  rawDomain: string,
  lookupFn?: AsyncDnsLookup
): Promise<{
  domain: string;
  resolvedIps: string[];
}> {
  if (typeof rawDomain === 'string' && isBlockedHostname(rawDomain)) {
    throw new SsrfError('Acceso denegado: dominio interno o reservado', 'SSRF_BLOCKED');
  }

  const parsed = DomainSchema.safeParse(rawDomain);
  if (!parsed.success) {
    throw new SsrfError(parsed.error.issues[0]?.message ?? 'Dominio inválido', 'SSRF_BLOCKED');
  }

  const domain = parsed.data;
  if (isBlockedHostname(domain)) {
    throw new SsrfError('Acceso denegado: dominio interno o reservado', 'SSRF_BLOCKED');
  }

  const resolver = lookupFn ?? ((host, opts) => lookup(host, opts));
  let records: LookupAddressRecord[];
  try {
    records = await resolveWithTimeout(domain, resolver, DNS_LOOKUP_TIMEOUT_MS);
  } catch {
    throw new SsrfError(
      `No se pudo resolver el dominio "${domain}" mediante DNS`,
      'DNS_RESOLUTION_FAILED'
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfError(
      `El dominio "${domain}" no devolvió direcciones IP`,
      'DNS_RESOLUTION_FAILED'
    );
  }

  const resolvedIps = Array.from(
    new Set(records.map((r) => (typeof r?.address === 'string' ? r.address.trim() : '')).filter(Boolean))
  );

  if (resolvedIps.length === 0) {
    throw new SsrfError(
      `El dominio "${domain}" no devolvió direcciones IP`,
      'DNS_RESOLUTION_FAILED'
    );
  }

  for (const ip of resolvedIps) {
    if (isBlockedIp(ip)) {
      throw new SsrfError(
        `Bloqueo SSRF: el dominio "${domain}" resuelve a una IP privada o reservada (${ip})`,
        'SSRF_BLOCKED'
      );
    }
  }

  return { domain, resolvedIps };
}

function normalizeHostKey(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '');
}

export function createPinnedLookup(hostname: string, resolvedIps: string[]): PinnedLookupFunction {
  const expectedHost = normalizeHostKey(hostname);
  if (!expectedHost) {
    throw new SsrfError('Hostname inválido para lookup fijado', 'SSRF_BLOCKED');
  }

  const records: LookupAddress[] = [];
  const seen = new Set<string>();
  for (const rawIp of resolvedIps) {
    const ip = typeof rawIp === 'string' ? rawIp.trim() : '';
    const family = isIP(ip);
    if (family !== 4 && family !== 6) {
      throw new SsrfError(`Dirección IP inválida en lookup fijado: ${rawIp}`, 'SSRF_BLOCKED');
    }
    if (!seen.has(ip)) {
      seen.add(ip);
      records.push({ address: ip, family });
    }
  }

  if (records.length === 0) {
    throw new SsrfError('No hay IPs válidas fijadas para la conexión', 'SSRF_BLOCKED');
  }

  const pinnedLookup = (
    reqHostname: string,
    optionsOrCallback:
      | LookupOptions
      | number
      | ((
          err: NodeJS.ErrnoException | null,
          address: string | LookupAddress[],
          family?: number
        ) => void),
    maybeCallback?: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number
    ) => void
  ): void => {
    const callback = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback;
    if (!callback) return;

    const opts: LookupOptions =
      typeof optionsOrCallback === 'number'
        ? { family: optionsOrCallback }
        : typeof optionsOrCallback === 'object' && optionsOrCallback !== null
          ? optionsOrCallback
          : {};

    const normalizedReqHost = normalizeHostKey(reqHostname);
    if (normalizedReqHost !== expectedHost) {
      callback(
        new SsrfError(
          `Bloqueo SSRF: host inesperado en lookup fijado (${normalizedReqHost})`,
          'SSRF_BLOCKED'
        ) as NodeJS.ErrnoException,
        ''
      );
      return;
    }

    const reqFamily =
      opts.family === 4 || opts.family === 'IPv4'
        ? 4
        : opts.family === 6 || opts.family === 'IPv6'
          ? 6
          : 0;

    const filtered = reqFamily === 0 ? records : records.filter((r) => r.family === reqFamily);
    if (filtered.length === 0) {
      callback(
        new SsrfError(
          `No hay direcciones IPv${reqFamily} fijadas para "${normalizedReqHost}"`,
          'SSRF_BLOCKED'
        ) as NodeJS.ErrnoException,
        ''
      );
      return;
    }

    if (opts.all) {
      // Return fresh object clones because Bun 1.2.14 sorts lookup results in place.
      callback(
        null,
        filtered.map((r) => ({ address: r.address, family: r.family }))
      );
      return;
    }

    callback(null, filtered[0].address, filtered[0].family);
  };

  return pinnedLookup as PinnedLookupFunction;
}

export async function validateTargetUrl(
  rawUrl: string,
  lookupFn?: AsyncDnsLookup
): Promise<{
  url: URL;
  resolvedIps: string[];
}> {
  if (typeof rawUrl !== 'string' || CONTROL_CHARS_RE.test(rawUrl)) {
    throw new SsrfError('URL de destino inválida', 'SSRF_BLOCKED');
  }

  let url: URL;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    throw new SsrfError('URL de destino inválida', 'SSRF_BLOCKED');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfError(`Esquema de URL no permitido: ${url.protocol}`, 'SSRF_BLOCKED');
  }

  if (url.username !== '' || url.password !== '') {
    throw new SsrfError('Las credenciales embebidas en la URL no están permitidas', 'SSRF_BLOCKED');
  }

  if (url.port !== '' && url.port !== '80' && url.port !== '443') {
    throw new SsrfError(`Puerto de destino no permitido: ${url.port}`, 'SSRF_BLOCKED');
  }

  if (!url.hostname) {
    throw new SsrfError('URL de destino sin nombre de host', 'SSRF_BLOCKED');
  }

  const isBracketedIpv6 = url.hostname.startsWith('[') && url.hostname.endsWith(']');
  const bareHost = url.hostname.replace(/^\[|\]$/g, '');
  const ipVersion = isIP(bareHost);

  if (isBracketedIpv6 && ipVersion !== 6) {
    throw new SsrfError('Dirección IPv6 literal inválida en la URL', 'SSRF_BLOCKED');
  }

  if (ipVersion !== 0) {
    if (isBlockedIp(bareHost)) {
      throw new SsrfError(
        `Bloqueo SSRF: la URL apunta a una IP privada o reservada (${bareHost})`,
        'SSRF_BLOCKED'
      );
    }
    return { url, resolvedIps: [bareHost] };
  }

  const cleanHost = bareHost.replace(/\.+$/, '');
  const resolved = await validateAndResolveDomain(cleanHost, lookupFn);
  if (url.hostname !== resolved.domain) {
    url.hostname = resolved.domain;
  }

  return { url, resolvedIps: resolved.resolvedIps };
}

export type { LookupFunction };
