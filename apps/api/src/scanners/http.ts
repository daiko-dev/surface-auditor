import http from 'node:http';
import https from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import {
  DomainSchema,
  type HeaderSeverity,
  type HttpScanResult,
  type SecurityHeaderResult
} from '../schemas';
import {
  type AsyncDnsLookup,
  createPinnedLookup,
  isBlockedHostname,
  isBlockedIp,
  SsrfError,
  validateAndResolveDomain,
  validateTargetUrl
} from '../security/ssrf';

export interface HeaderSpec {
  name: string;
  severity: HeaderSeverity;
  recommendation: string;
}

export const SECURITY_HEADERS: HeaderSpec[] = [
  {
    name: 'strict-transport-security',
    severity: 'high',
    recommendation:
      'Configurar HSTS (ej. max-age=31536000; includeSubDomains; preload) para forzar conexiones HTTPS.'
  },
  {
    name: 'content-security-policy',
    severity: 'high',
    recommendation:
      "Definir una política CSP restrictiva (default-src 'self') para mitigar ataques XSS e inyección de scripts."
  },
  {
    name: 'x-frame-options',
    severity: 'medium',
    recommendation:
      'Añadir X-Frame-Options: DENY o SAMEORIGIN (o frame-ancestors en CSP) para prevenir Clickjacking.'
  },
  {
    name: 'x-content-type-options',
    severity: 'medium',
    recommendation:
      'Establecer X-Content-Type-Options: nosniff para evitar MIME-type sniffing en el navegador.'
  },
  {
    name: 'permissions-policy',
    severity: 'low',
    recommendation:
      'Configurar Permissions-Policy para restringir APIs sensibles del navegador (cámara, micrófono, geolocalización).'
  },
  {
    name: 'referrer-policy',
    severity: 'low',
    recommendation:
      'Configurar Referrer-Policy (ej. strict-origin-when-cross-origin o no-referrer) para limitar fuga de URLs.'
  }
];

export interface PinnedHttpRequestParams {
  url: URL;
  resolvedIps: string[];
  timeoutMs: number;
  lookup: LookupFunction;
}

export interface RawHttpResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
}

export type PinnedHttpRequester = (params: PinnedHttpRequestParams) => Promise<RawHttpResponse>;

export interface ScanHttpOptions {
  lookupFn?: AsyncDnsLookup;
  requestFn?: PinnedHttpRequester;
  maxRedirects?: number;
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_REDIRECTS = 5;
const MAX_HEADER_VALUE_LEN = 512;
const MAX_STACK_VALUE_LEN = 128;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export function executePinnedHttpRequest(params: PinnedHttpRequestParams): Promise<RawHttpResponse> {
  const isHttps = params.url.protocol === 'https:';
  const defaultPort = isHttps ? 443 : 80;
  const port = params.url.port ? Number.parseInt(params.url.port, 10) : defaultPort;
  const isDefaultPort = port === defaultPort;
  const bareHostname = params.url.hostname.replace(/^\[|\]$/g, '');
  // Explicit Host without default :443/:80 prevents Bun 1.2.14 TLS SAN mismatch under custom lookup.
  const hostHeader = isDefaultPort ? params.url.hostname : `${params.url.hostname}:${port}`;
  const path = `${params.url.pathname || '/'}${params.url.search}`;

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const controller = new AbortController();
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
    };

    const finishResolve = (result: RawHttpResponse) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const reqHeaders = {
      Host: hostHeader,
      'User-Agent': 'surface-auditor/1.0 (passive-security-headers-check)',
      Accept: '*/*',
      Connection: 'close'
    };

    const commonOpts = {
      agent: false as const,
      hostname: bareHostname,
      port,
      method: 'GET',
      path,
      lookup: params.lookup,
      signal: controller.signal,
      headers: reqHeaders
    };

    const req = isHttps
      ? https.request({
          ...commonOpts,
          servername: isIP(bareHostname) === 0 ? bareHostname : undefined
        })
      : http.request(commonOpts);

    // Reject explicitly on timer because Bun 1.2.14 swallows AbortError without emitting 'error'.
    timer = setTimeout(() => {
      finishReject(new Error('HTTP_TIMEOUT'));
      controller.abort();
      req.destroy();
    }, Math.max(1, params.timeoutMs));

    req.on('response', (res) => {
      const statusCode = res.statusCode ?? 0;
      const headers = { ...res.headers };
      res.destroy();
      req.destroy();
      finishResolve({ statusCode, headers });
    });

    req.on('error', (err) => {
      finishReject(err);
    });

    req.end();
  });
}

function getHeaderRaw(
  headers: Record<string, string | string[] | undefined>,
  targetName: string
): string | null {
  const lowerTarget = targetName.toLowerCase();
  let raw = headers[lowerTarget];
  if (raw === undefined) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === lowerTarget) {
        raw = v;
        break;
      }
    }
  }

  if (raw === undefined) return null;
  const joined = Array.isArray(raw)
    ? raw
        .map((v) => v.trim())
        .filter((v) => v.length > 0)
        .join(', ')
    : raw.trim();
  return joined;
}

function truncateValue(value: string | null, maxLen: number): string | null {
  if (value === null || value.length === 0) return null;
  return value.length > maxLen ? value.slice(0, maxLen) : value;
}

export async function scanHttp(
  domain: string,
  resolvedIps?: string[],
  options?: ScanHttpOptions
): Promise<HttpScanResult> {
  if (isBlockedHostname(domain)) {
    throw new SsrfError('Acceso denegado: dominio interno o reservado', 'SSRF_BLOCKED');
  }

  const parsedDomain = DomainSchema.safeParse(domain);
  if (!parsedDomain.success) {
    throw new SsrfError(
      parsedDomain.error.issues[0]?.message ?? 'Dominio inválido',
      'SSRF_BLOCKED'
    );
  }

  const cleanDomain = parsedDomain.data;
  let currentIps: string[];

  if (resolvedIps !== undefined) {
    const hasInvalidIp =
      resolvedIps.length === 0 ||
      resolvedIps.some((ip) => {
        if (typeof ip !== 'string') return true;
        const trimmed = ip.trim();
        return trimmed.length === 0 || isIP(trimmed) === 0 || isBlockedIp(trimmed);
      });

    if (hasInvalidIp) {
      throw new SsrfError(
        `Bloqueo SSRF: direcciones IP fijadas inválidas o reservadas para "${cleanDomain}"`,
        'SSRF_BLOCKED'
      );
    }

    currentIps = Array.from(new Set(resolvedIps.map((ip) => ip.trim())));
  } else {
    const resolved = await validateAndResolveDomain(cleanDomain, options?.lookupFn);
    currentIps = resolved.resolvedIps;
  }

  let currentUrl = new URL(`https://${cleanDomain}/`);
  const maxRedirects = options?.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;
  const requester = options?.requestFn ?? executePinnedHttpRequest;

  let finalResponse: RawHttpResponse;

  for (let redirects = 0; ; redirects++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error('HTTP_TIMEOUT');
    }

    const lookup = createPinnedLookup(currentUrl.hostname, currentIps);
    const res = await requester({
      url: currentUrl,
      resolvedIps: currentIps,
      timeoutMs: remainingMs,
      lookup
    });

    if (REDIRECT_STATUSES.has(res.statusCode)) {
      const location = getHeaderRaw(res.headers, 'location');
      if (location !== null && location.length > 0) {
        if (CONTROL_CHARS_RE.test(location)) {
          throw new SsrfError(
            'Cabecera Location de redirección contiene caracteres inválidos',
            'SSRF_BLOCKED'
          );
        }

        if (redirects >= maxRedirects) {
          throw new Error(`Demasiadas redirecciones HTTP (máximo ${maxRedirects})`);
        }

        let nextUrlRaw: string;
        try {
          nextUrlRaw = new URL(location, currentUrl).toString();
        } catch {
          throw new SsrfError('Cabecera Location de redirección inválida', 'SSRF_BLOCKED');
        }

        const validated = await validateTargetUrl(nextUrlRaw, options?.lookupFn);
        currentUrl = validated.url;
        currentIps = validated.resolvedIps;
        continue;
      }
    }

    finalResponse = res;
    break;
  }

  const headers: SecurityHeaderResult[] = SECURITY_HEADERS.map((spec) => {
    const rawVal = getHeaderRaw(finalResponse.headers, spec.name);
    const truncated = rawVal === null ? null : rawVal.slice(0, MAX_HEADER_VALUE_LEN);
    return {
      name: spec.name,
      present: truncated !== null && truncated.length > 0,
      value: truncated,
      severity: spec.severity,
      recommendation: spec.recommendation
    };
  });

  const server = truncateValue(getHeaderRaw(finalResponse.headers, 'server'), MAX_STACK_VALUE_LEN);
  const poweredBy = truncateValue(
    getHeaderRaw(finalResponse.headers, 'x-powered-by'),
    MAX_STACK_VALUE_LEN
  );
  const missingCount = headers.filter((h) => !h.present).length;

  return {
    url: currentUrl.toString(),
    statusCode: finalResponse.statusCode,
    headers,
    exposedStack: {
      server,
      poweredBy
    },
    missingCount
  };
}
