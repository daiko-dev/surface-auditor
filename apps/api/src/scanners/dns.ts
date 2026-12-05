import { resolve4, resolve6, resolveMx, resolveNs, resolveTxt } from 'node:dns/promises';
import { isIP } from 'node:net';
import type { DmarcAnalysis, DnsScanResult, SpfAnalysis } from '../schemas';

export interface DnsResolver {
  resolve4(domain: string): Promise<string[]>;
  resolve6(domain: string): Promise<string[]>;
  resolveMx(domain: string): Promise<Array<{ exchange: string; priority: number }>>;
  resolveNs(domain: string): Promise<string[]>;
  resolveTxt(domain: string): Promise<string[][]>;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface ScanDnsOptions {
  resolver?: Partial<DnsResolver>;
  fetcher?: FetchLike;
  dohUrls?: string[];
  timeoutMs?: number;
  dohTimeoutMs?: number;
  onWarning?: (warning: string) => void;
}

const DEFAULT_DNS_TIMEOUT_MS = 5000;
const DEFAULT_DOH_TIMEOUT_MS = 4000;
const DEFAULT_DOH_URLS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/resolve'
];
const NO_DATA_ERROR_CODES = new Set(['ENODATA', 'ENOTFOUND', 'NODATA', 'NOTFOUND']);

const DNS_TYPE_NUM: Record<'A' | 'NS' | 'MX' | 'TXT' | 'AAAA', number> = {
  A: 1,
  NS: 2,
  MX: 15,
  TXT: 16,
  AAAA: 28
};

type TimeoutResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: unknown; timedOut: boolean };

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<TimeoutResult<T>> {
  // Attach rejection handler upfront so late rejections after timeout never leak unhandled errors.
  const safePromise: Promise<TimeoutResult<T>> = promise.then(
    (value) => ({ ok: true as const, value }),
    (error) => ({ ok: false as const, error, timedOut: false })
  );

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<TimeoutResult<T>>((resolve) => {
    timer = setTimeout(() => {
      resolve({ ok: false, error: new Error('DNS_TIMEOUT'), timedOut: true });
    }, ms);
  });

  try {
    return await Promise.race([safePromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function isNoDataError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const code = (error as { code?: unknown }).code;
  return typeof code === 'string' && NO_DATA_ERROR_CODES.has(code.toUpperCase());
}

function parseDohTxtData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) {
    return trimmed;
  }

  const out: string[] = [];
  let i = 0;

  while (i < trimmed.length) {
    while (i < trimmed.length && /\s/.test(trimmed[i])) i++;
    if (i >= trimmed.length) break;

    if (trimmed[i] !== '"') {
      out.push(trimmed.slice(i));
      break;
    }

    i++;
    while (i < trimmed.length && trimmed[i] !== '"') {
      if (trimmed[i] === '\\' && i + 1 < trimmed.length) {
        const decimalSlice = trimmed.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(decimalSlice)) {
          const code = Number.parseInt(decimalSlice, 10);
          if (code <= 255) {
            out.push(String.fromCharCode(code));
            i += 4;
            continue;
          }
        }
        out.push(trimmed[i + 1]);
        i += 2;
        continue;
      }
      out.push(trimmed[i]);
      i++;
    }

    if (i < trimmed.length && trimmed[i] === '"') i++;
  }

  return out.join('');
}

interface DohJsonResponse {
  Status?: unknown;
  Answer?: Array<{ type?: unknown; data?: unknown }>;
}

async function queryDohAnswers(
  qname: string,
  qtype: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT',
  options?: ScanDnsOptions
): Promise<{ ok: true; answers: Array<{ type?: unknown; data?: unknown }> } | { ok: false }> {
  const envDoh = process.env.DOH_API_URL?.trim();
  const endpoints = options?.dohUrls ?? (envDoh ? [envDoh] : DEFAULT_DOH_URLS);
  const fetcher = options?.fetcher ?? fetch;
  const timeoutMs = options?.dohTimeoutMs ?? DEFAULT_DOH_TIMEOUT_MS;

  for (const rawEndpoint of endpoints) {
    const endpoint = rawEndpoint.trim();
    if (!endpoint) continue;

    const sep = endpoint.includes('?') ? '&' : '?';
    const url = `${endpoint}${sep}name=${encodeURIComponent(qname)}&type=${qtype}`;

    try {
      const response = await fetcher(url, {
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          Accept: 'application/dns-json',
          'User-Agent': 'surface-auditor/1.0 (passive-osint)'
        }
      });

      if (!response.ok) {
        await response.body?.cancel?.().catch(() => {});
        continue;
      }

      const data = (await response.json()) as DohJsonResponse;
      if (!data || typeof data !== 'object' || typeof data.Status !== 'number') {
        continue;
      }

      if (data.Status === 3) {
        return { ok: true, answers: [] };
      }

      if (data.Status !== 0) {
        continue;
      }

      const answers = Array.isArray(data.Answer) ? data.Answer : [];
      return { ok: true, answers };
    } catch {
      continue;
    }
  }

  return { ok: false };
}

async function resolveWithDohFallback<T>(
  qname: string,
  qtype: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT',
  nativePromise: Promise<T[]>,
  mapDohAnswers: (answers: Array<{ type?: unknown; data?: unknown }>) => T[],
  options?: ScanDnsOptions
): Promise<T[]> {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const result = await withTimeout(nativePromise, timeoutMs);

  if (result.ok) {
    return result.value;
  }

  if (!result.timedOut && isNoDataError(result.error)) {
    return [];
  }

  // Fallback to DoH JSON when native UDP DNS times out (e.g. Bun 1.2.14 resolveTxt ETIMEOUT) or fails transiently.
  const dohResult = await queryDohAnswers(qname, qtype, options);
  if (dohResult.ok) {
    return mapDohAnswers(dohResult.answers);
  }

  options?.onWarning?.(`Consulta DNS ${qtype} para "${qname}" falló (DNS nativo y DoH)`);
  return [];
}

export function analyzeSpf(txtRecords: string[]): SpfAnalysis {
  const spfRecords = txtRecords
    .map((r) => r.trim())
    .filter((r) => /^v=spf1(?:\s|$)/i.test(r));

  if (spfRecords.length === 0) {
    return {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se encontró registro SPF (v=spf1). Cualquier servidor podría suplantar correos del dominio.'
    };
  }

  if (spfRecords.length > 1) {
    return {
      present: true,
      record: spfRecords.join(' | '),
      policy: 'permissive',
      detail:
        'Múltiples registros SPF (v=spf1) detectados: configuración inválida según RFC 7208 (PermError).'
    };
  }

  const spfRecord = spfRecords[0];
  const tokens = spfRecord.split(/\s+/).slice(1);
  let allQualifier: string | null = null;

  for (const token of tokens) {
    const match = token.match(/^([+\-~?])?all$/i);
    if (match) {
      allQualifier = match[1] ?? '+';
      break;
    }
  }

  if (allQualifier === '+') {
    return {
      present: true,
      record: spfRecord,
      policy: 'permissive',
      detail:
        'Política SPF permisiva (+all o all sin calificador): autoriza a cualquier IP a enviar correo en nombre del dominio.'
    };
  }
  if (allQualifier === '-') {
    return {
      present: true,
      record: spfRecord,
      policy: 'strict',
      detail: 'Política SPF estricta (-all): rechaza remitentes no autorizados.'
    };
  }
  if (allQualifier === '~') {
    return {
      present: true,
      record: spfRecord,
      policy: 'softfail',
      detail: 'Política SPF en modo softfail (~all): marca como sospechosos los correos no autorizados.'
    };
  }

  return {
    present: true,
    record: spfRecord,
    policy: 'neutral',
    detail: 'Registro SPF presente con política neutral (?all o sin mecanismo final).'
  };
}

export function analyzeDmarc(dmarcTxtRecords: string[]): DmarcAnalysis {
  const dmarcRecords = dmarcTxtRecords
    .map((r) => r.trim())
    .filter((r) => /^v=dmarc1(?:\s*;|\s|$)/i.test(r));

  if (dmarcRecords.length === 0) {
    return {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se encontró registro DMARC en _dmarc. Sin visibilidad ni bloqueo ante spoofing.'
    };
  }

  if (dmarcRecords.length > 1) {
    return {
      present: true,
      record: dmarcRecords.join(' | '),
      policy: 'missing',
      detail:
        'Múltiples registros DMARC (v=DMARC1) detectados: configuración inválida según RFC 7489.'
    };
  }

  const dmarcRecord = dmarcRecords[0];
  const match = dmarcRecord.match(/(?:^|;)\s*p\s*=\s*(reject|quarantine|none)(?=\s*(?:;|$))/i);
  if (!match) {
    return {
      present: true,
      record: dmarcRecord,
      policy: 'missing',
      detail:
        'Registro DMARC inválido: falta la etiqueta obligatoria p= (reject, quarantine o none).'
    };
  }

  const policy = match[1].toLowerCase() as 'reject' | 'quarantine' | 'none';

  if (policy === 'reject') {
    return {
      present: true,
      record: dmarcRecord,
      policy: 'reject',
      detail: 'Política DMARC óptima (p=reject): bloquea correos fraudulentos que fallen SPF/DKIM.'
    };
  }
  if (policy === 'quarantine') {
    return {
      present: true,
      record: dmarcRecord,
      policy: 'quarantine',
      detail: 'Política DMARC moderada (p=quarantine): envía a spam los correos no autenticados.'
    };
  }

  return {
    present: true,
    record: dmarcRecord,
    policy: 'none',
    detail: 'Política DMARC en modo monitoreo (p=none): no bloquea ni filtra correos suplantados.'
  };
}

function mapDohA(answers: Array<{ type?: unknown; data?: unknown }>): string[] {
  return answers
    .filter((a) => a.type === DNS_TYPE_NUM.A && typeof a.data === 'string')
    .map((a) => (a.data as string).trim())
    .filter((ip) => isIP(ip) === 4);
}

function mapDohAaaa(answers: Array<{ type?: unknown; data?: unknown }>): string[] {
  return answers
    .filter((a) => a.type === DNS_TYPE_NUM.AAAA && typeof a.data === 'string')
    .map((a) => (a.data as string).trim())
    .filter((ip) => isIP(ip) === 6);
}

function mapDohMx(
  answers: Array<{ type?: unknown; data?: unknown }>
): Array<{ exchange: string; priority: number }> {
  const results: Array<{ exchange: string; priority: number }> = [];
  for (const ans of answers) {
    if (ans.type !== DNS_TYPE_NUM.MX || typeof ans.data !== 'string') continue;
    const match = ans.data.trim().match(/^(\d+)\s+(\S+)$/);
    if (!match) continue;
    const priority = Number.parseInt(match[1], 10);
    if (!Number.isFinite(priority) || priority < 0 || priority > 65535) continue;
    const rawExchange = match[2].toLowerCase();
    const exchange = rawExchange === '.' ? '' : rawExchange.replace(/\.+$/, '');
    results.push({ exchange, priority });
  }
  return results;
}

function mapDohNs(answers: Array<{ type?: unknown; data?: unknown }>): string[] {
  return answers
    .filter((a) => a.type === DNS_TYPE_NUM.NS && typeof a.data === 'string')
    .map((a) => (a.data as string).trim().toLowerCase().replace(/\.+$/, ''))
    .filter(Boolean);
}

function mapDohTxt(answers: Array<{ type?: unknown; data?: unknown }>): string[][] {
  return answers
    .filter((a) => a.type === DNS_TYPE_NUM.TXT && typeof a.data === 'string')
    .map((a) => [parseDohTxtData(a.data as string)]);
}

export async function scanDns(domain: string, options?: ScanDnsOptions): Promise<DnsScanResult> {
  const targetDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const resolver: DnsResolver = {
    resolve4: options?.resolver?.resolve4 ?? resolve4,
    resolve6: options?.resolver?.resolve6 ?? resolve6,
    resolveMx: options?.resolver?.resolveMx ?? resolveMx,
    resolveNs: options?.resolver?.resolveNs ?? resolveNs,
    resolveTxt: options?.resolver?.resolveTxt ?? resolveTxt
  };

  const dmarcDomain = `_dmarc.${targetDomain}`;

  const [a, aaaa, mxRaw, nsRaw, txtRaw, dmarcTxtRaw] = await Promise.all([
    resolveWithDohFallback(targetDomain, 'A', resolver.resolve4(targetDomain), mapDohA, options),
    resolveWithDohFallback(
      targetDomain,
      'AAAA',
      resolver.resolve6(targetDomain),
      mapDohAaaa,
      options
    ),
    resolveWithDohFallback(targetDomain, 'MX', resolver.resolveMx(targetDomain), mapDohMx, options),
    resolveWithDohFallback(targetDomain, 'NS', resolver.resolveNs(targetDomain), mapDohNs, options),
    resolveWithDohFallback(
      targetDomain,
      'TXT',
      resolver.resolveTxt(targetDomain),
      mapDohTxt,
      options
    ),
    resolveWithDohFallback(
      dmarcDomain,
      'TXT',
      resolver.resolveTxt(dmarcDomain),
      mapDohTxt,
      options
    )
  ]);

  const mx = mxRaw
    .map((entry) => ({
      priority: entry.priority,
      exchange: entry.exchange.trim().toLowerCase().replace(/\.+$/, '')
    }))
    .sort((x, y) => x.priority - y.priority);

  const ns = nsRaw
    .map((entry) => entry.trim().toLowerCase().replace(/\.+$/, ''))
    .filter(Boolean);

  const txt = txtRaw.map((chunks) => chunks.join(''));
  const dmarcTxt = dmarcTxtRaw.map((chunks) => chunks.join(''));

  return {
    a,
    aaaa,
    mx,
    ns,
    txt,
    spf: analyzeSpf(txt),
    dmarc: analyzeDmarc(dmarcTxt)
  };
}
