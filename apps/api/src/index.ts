import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { getConnInfo } from 'hono/bun';
import { bodyLimit } from 'hono/body-limit';
import { cors } from 'hono/cors';
import { HTTPException } from 'hono/http-exception';
import { secureHeaders } from 'hono/secure-headers';
import { isIP } from 'node:net';
import {
  generateExecutiveReport,
  LlmConfigError,
  LlmUpstreamError
} from './ai/report';
import {
  computeSubdomainDiff,
  diffScans,
  getPreviousSubdomains,
  getScanById,
  HistoryDiffError,
  listRecentScans,
  saveScan
} from './db/history';
import { scanCrt } from './scanners/crt';
import { scanDns } from './scanners/dns';
import { scanHttp, SECURITY_HEADERS } from './scanners/http';
import {
  AnalyzeRequestSchema,
  type CrtScanResult,
  DiffQuerySchema,
  type DnsScanResult,
  HistoryQuerySchema,
  type HttpScanResult,
  IdParamSchema,
  type ScanReport,
  ScanRequestSchema
} from './schemas';
import { calculateRiskScore } from './scoring';
import { SsrfError, validateAndResolveDomain } from './security/ssrf';

export interface AppDeps {
  validateAndResolveDomain?: typeof validateAndResolveDomain;
  scanCrt?: typeof scanCrt;
  scanDns?: typeof scanDns;
  scanHttp?: typeof scanHttp;
  generateExecutiveReport?: typeof generateExecutiveReport;
  getPreviousSubdomains?: typeof getPreviousSubdomains;
  computeSubdomainDiff?: typeof computeSubdomainDiff;
  saveScan?: typeof saveScan;
  listRecentScans?: typeof listRecentScans;
  getScanById?: typeof getScanById;
  diffScans?: typeof diffScans;
  isLlmConfigured?: () => boolean;
  corsOrigin?: string;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  rateLimitMaxEntries?: number;
  trustProxy?: boolean;
  scanBodyLimitBytes?: number;
  analyzeBodyLimitBytes?: number;
  now?: () => number;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

const DEFAULT_SCAN_BODY_LIMIT = 16 * 1024;
const DEFAULT_ANALYZE_BODY_LIMIT = 1024 * 1024;
const DEFAULT_RATE_LIMIT_MAX = 30;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_RATE_LIMIT_MAX_ENTRIES = 10_000;
const MAX_WARNINGS = 50;
const MAX_WARNING_LENGTH = 512;

function parsePort(rawPort: string | undefined): number {
  const trimmed = rawPort?.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return 3001;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 65535) return 3001;
  return parsed;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const trimmed = raw?.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return fallback;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function parseBooleanFlag(raw: string | undefined, fallback: boolean): boolean {
  const trimmed = raw?.trim().toLowerCase();
  if (trimmed === 'true' || trimmed === '1') return true;
  if (trimmed === 'false' || trimmed === '0') return false;
  return fallback;
}

function resolveCorsOrigin(requestOrigin: string, override?: string): string | null {
  const normalizedRequest = requestOrigin.trim().replace(/\/+$/, '');
  if (!normalizedRequest) return null;

  const rawAllowed =
    override !== undefined
      ? override
      : process.env.CORS_ORIGIN?.trim() || 'http://localhost:5173';
  const allowedOrigins = rawAllowed
    .split(',')
    .map((entry) => entry.trim().replace(/\/+$/, ''))
    .filter(Boolean);

  return allowedOrigins.includes(normalizedRequest) ? requestOrigin : null;
}

function normalizeIpCandidate(raw: string): string | null {
  let candidate = raw.trim();
  if (!candidate) return null;

  if (candidate.startsWith('[')) {
    const closeIdx = candidate.indexOf(']');
    if (closeIdx === -1) return null;
    const inner = candidate.slice(1, closeIdx);
    const trailing = candidate.slice(closeIdx + 1);
    if (trailing && !/^:\d+$/.test(trailing)) return null;
    candidate = inner;
  } else {
    const ipv4WithPort = candidate.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
    if (ipv4WithPort) {
      candidate = ipv4WithPort[1];
    }
  }

  return isIP(candidate) !== 0 ? candidate : null;
}

function resolveClientIp(c: Context, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = c.req.header('x-forwarded-for');
    if (xff) {
      const parsed = normalizeIpCandidate(xff.split(',')[0] ?? '');
      if (parsed) return parsed;
    }

    const xri = c.req.header('x-real-ip');
    if (xri) {
      const parsed = normalizeIpCandidate(xri);
      if (parsed) return parsed;
    }
  }

  try {
    const info = getConnInfo(c);
    const rawAddr = info?.remote?.address?.trim();
    if (rawAddr) {
      const parsed = normalizeIpCandidate(rawAddr);
      if (parsed) return parsed;
    }
  } catch {
    // getConnInfo throws under app.request() when no Bun server socket context is present.
  }

  return '127.0.0.1';
}

type JsonReadResult =
  | { ok: true; data: unknown }
  | {
      ok: false;
      status: 400 | 413;
      code: 'VALIDATION_ERROR' | 'PAYLOAD_TOO_LARGE';
      error: string;
    };

async function readJsonBodyWithLimit(c: Context, maxSize: number): Promise<JsonReadResult> {
  let rawText: string;
  try {
    rawText = await c.req.text();
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'VALIDATION_ERROR',
      error: 'No se pudo leer el cuerpo de la petición.'
    };
  }

  if (Buffer.byteLength(rawText, 'utf8') > maxSize) {
    return {
      ok: false,
      status: 413,
      code: 'PAYLOAD_TOO_LARGE',
      error: `El cuerpo de la petición excede el límite permitido (${maxSize} bytes).`
    };
  }

  if (!rawText.trim()) {
    return {
      ok: false,
      status: 400,
      code: 'VALIDATION_ERROR',
      error: 'El cuerpo JSON de la petición no puede estar vacío.'
    };
  }

  try {
    return { ok: true, data: JSON.parse(rawText) };
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'VALIDATION_ERROR',
      error: 'Cuerpo JSON malformado.'
    };
  }
}

function createBodyLimitMiddleware(maxSize: number): MiddlewareHandler {
  return bodyLimit({
    maxSize,
    onError: (c) =>
      c.json(
        {
          error: `El cuerpo de la petición excede el límite permitido (${maxSize} bytes).`,
          code: 'PAYLOAD_TOO_LARGE'
        },
        413
      )
  });
}

function buildFallbackDns(): DnsScanResult {
  return {
    a: [],
    aaaa: [],
    mx: [],
    ns: [],
    txt: [],
    spf: {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se pudieron consultar los registros SPF del dominio.'
    },
    dmarc: {
      present: false,
      record: null,
      policy: 'missing',
      detail: 'No se pudo consultar el registro DMARC del dominio.'
    }
  };
}

function buildFallbackHttp(domain: string): HttpScanResult {
  return {
    url: `https://${domain}/`,
    statusCode: null,
    headers: SECURITY_HEADERS.map((spec) => ({
      name: spec.name,
      present: false,
      value: null,
      severity: spec.severity,
      recommendation: spec.recommendation
    })),
    exposedStack: {
      server: null,
      poweredBy: null
    },
    missingCount: 0
  };
}

export function createApp(deps: AppDeps = {}): Hono {
  const app = new Hono();

  const resolveDomain = deps.validateAndResolveDomain ?? validateAndResolveDomain;
  const runCrt = deps.scanCrt ?? scanCrt;
  const runDns = deps.scanDns ?? scanDns;
  const runHttp = deps.scanHttp ?? scanHttp;
  const runReportGenerator = deps.generateExecutiveReport ?? generateExecutiveReport;
  const fetchPreviousSubdomains = deps.getPreviousSubdomains ?? getPreviousSubdomains;
  const calcSubdomainDiff = deps.computeSubdomainDiff ?? computeSubdomainDiff;
  const persistScan = deps.saveScan ?? saveScan;
  const fetchRecentScans = deps.listRecentScans ?? listRecentScans;
  const fetchScanById = deps.getScanById ?? getScanById;
  const compareScans = deps.diffScans ?? diffScans;
  const nowFn = deps.now ?? Date.now;

  const checkLlmConfigured =
    deps.isLlmConfigured ??
    (deps.generateExecutiveReport
      ? () => true
      : () => Boolean(process.env.LLM_API_KEY?.trim()));

  const scanBodyLimitBytes = deps.scanBodyLimitBytes ?? DEFAULT_SCAN_BODY_LIMIT;
  const analyzeBodyLimitBytes = deps.analyzeBodyLimitBytes ?? DEFAULT_ANALYZE_BODY_LIMIT;
  const rateStore = new Map<string, RateBucket>();

  const rateLimitMiddleware: MiddlewareHandler = async (c, next) => {
    const max =
      deps.rateLimitMax !== undefined
        ? Math.max(1, Math.trunc(deps.rateLimitMax))
        : parsePositiveInt(process.env.RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT_MAX);
    const windowMs =
      deps.rateLimitWindowMs !== undefined
        ? Math.max(1, Math.trunc(deps.rateLimitWindowMs))
        : parsePositiveInt(process.env.RATE_LIMIT_WINDOW_MS, DEFAULT_RATE_LIMIT_WINDOW_MS);
    const maxEntries =
      deps.rateLimitMaxEntries !== undefined
        ? Math.max(1, Math.trunc(deps.rateLimitMaxEntries))
        : DEFAULT_RATE_LIMIT_MAX_ENTRIES;
    const trustProxy =
      deps.trustProxy !== undefined
        ? deps.trustProxy
        : parseBooleanFlag(process.env.TRUST_PROXY, false);

    const now = nowFn();
    const ip = resolveClientIp(c, trustProxy);
    let bucket = rateStore.get(ip);

    if (bucket && bucket.resetAt <= now) {
      rateStore.delete(ip);
      bucket = undefined;
    }

    if (!bucket) {
      if (rateStore.size >= maxEntries) {
        for (const [key, candidate] of rateStore) {
          if (candidate.resetAt <= now) {
            rateStore.delete(key);
          }
        }
        while (rateStore.size >= maxEntries) {
          const oldestKey = rateStore.keys().next().value;
          if (oldestKey === undefined) break;
          rateStore.delete(oldestKey);
        }
      }

      bucket = { count: 1, resetAt: now + windowMs };
      rateStore.set(ip, bucket);
    } else {
      // Refresh LRU insertion order so active clients are not prematurely evicted.
      rateStore.delete(ip);
      rateStore.set(ip, bucket);

      if (bucket.count >= max) {
        const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
        c.header('Retry-After', String(retryAfter));
        c.header('X-RateLimit-Limit', String(max));
        c.header('X-RateLimit-Remaining', '0');
        c.header('X-RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));
        return c.json(
          {
            error: 'Has superado el límite de peticiones permitido. Espera antes de reintentar.',
            code: 'RATE_LIMITED',
            retryAfter
          },
          429
        );
      }

      bucket.count += 1;
    }

    c.header('X-RateLimit-Limit', String(max));
    c.header('X-RateLimit-Remaining', String(Math.max(0, max - bucket.count)));
    c.header('X-RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));
    await next();
  };

  app.use('*', secureHeaders());
  app.use(
    '*',
    cors({
      origin: (origin) => resolveCorsOrigin(origin, deps.corsOrigin),
      allowMethods: ['GET', 'POST', 'OPTIONS'],
      allowHeaders: ['Content-Type', 'Authorization'],
      maxAge: 600
    })
  );

  const healthHandler = (c: Context) =>
    c.json(
      {
        status: 'ok' as const,
        service: 'surface-auditor-api',
        timestamp: new Date(nowFn()).toISOString(),
        llmConfigured: checkLlmConfigured()
      },
      200
    );

  app.get('/health', healthHandler);
  app.get('/api/health', healthHandler);

  app.post(
    '/api/scan',
    rateLimitMiddleware,
    createBodyLimitMiddleware(scanBodyLimitBytes),
    async (c) => {
      const bodyResult = await readJsonBodyWithLimit(c, scanBodyLimitBytes);
      if (!bodyResult.ok) {
        return c.json(
          { error: bodyResult.error, code: bodyResult.code },
          bodyResult.status
        );
      }

      const parsed = ScanRequestSchema.safeParse(bodyResult.data);
      if (!parsed.success) {
        return c.json(
          {
            error: parsed.error.issues[0]?.message ?? 'Dominio inválido.',
            code: 'VALIDATION_ERROR',
            issues: parsed.error.issues
          },
          400
        );
      }

      const domain = parsed.data.domain;
      let resolvedIps: string[];

      try {
        const resolved = await resolveDomain(domain);
        resolvedIps = resolved.resolvedIps;
      } catch (err) {
        if (err instanceof SsrfError) {
          return c.json({ error: err.message, code: err.code }, 422);
        }
        return c.json(
          {
            error: `No se pudo resolver el dominio "${domain}" mediante DNS.`,
            code: 'DNS_RESOLUTION_FAILED'
          },
          422
        );
      }

      const warnings: string[] = [];
      const pushWarning = (raw: string) => {
        if (warnings.length >= MAX_WARNINGS) return;
        const clean = raw.trim().slice(0, MAX_WARNING_LENGTH);
        if (clean) warnings.push(clean);
      };

      const [crtResult, dnsResult, httpResult] = await Promise.allSettled([
        Promise.resolve().then(() => runCrt(domain)),
        Promise.resolve().then(() => runDns(domain, { onWarning: pushWarning })),
        Promise.resolve().then(() => runHttp(domain, resolvedIps))
      ]);

      // Propagate redirect-time SSRF violations instead of masking them as partial HTTP warnings.
      if (
        httpResult.status === 'rejected' &&
        httpResult.reason instanceof SsrfError &&
        httpResult.reason.code === 'SSRF_BLOCKED'
      ) {
        return c.json(
          { error: httpResult.reason.message, code: 'SSRF_BLOCKED' },
          422
        );
      }

      const crtOk = crtResult.status === 'fulfilled';
      let crt: CrtScanResult;
      if (crtResult.status === 'fulfilled') {
        crt = crtResult.value;
      } else {
        crt = { subdomains: [], total: 0 };
        const msg =
          crtResult.reason instanceof Error ? crtResult.reason.message : 'error inesperado';
        pushWarning(`Enumeración crt.sh no disponible: ${msg}`);
      }

      let dns: DnsScanResult;
      if (dnsResult.status === 'fulfilled') {
        dns = dnsResult.value;
      } else {
        const msg =
          dnsResult.reason instanceof Error ? dnsResult.reason.message : 'error inesperado';
        pushWarning(`Auditoría DNS falló: ${msg}`);
        dns = buildFallbackDns();
      }

      let http: HttpScanResult;
      if (httpResult.status === 'fulfilled') {
        http = httpResult.value;
      } else {
        const msg =
          httpResult.reason instanceof Error ? httpResult.reason.message : 'error inesperado';
        pushWarning(`Inspección HTTP falló: ${msg}`);
        http = buildFallbackHttp(domain);
      }

      const { riskScore, riskLevel } = calculateRiskScore(dns, http);
      // Read previous healthy CT baseline before inserting the current scan.
      const previous = fetchPreviousSubdomains(domain);
      const diff = calcSubdomainDiff(crt.subdomains, previous, crtOk);

      const report: ScanReport = {
        domain,
        scannedAt: new Date(nowFn()).toISOString(),
        riskScore,
        riskLevel,
        warnings,
        crt,
        dns,
        http,
        diff
      };

      const id = persistScan(report, crtOk);
      report.id = id;

      return c.json(report, 200);
    }
  );

  app.post(
    '/api/analyze',
    rateLimitMiddleware,
    createBodyLimitMiddleware(analyzeBodyLimitBytes),
    async (c) => {
      if (!checkLlmConfigured()) {
        return c.json(
          {
            error:
              'LLM_API_KEY no está configurada en el servidor. Configura LLM_API_KEY y LLM_API_URL en .env para habilitar el análisis con IA.',
            code: 'LLM_NOT_CONFIGURED'
          },
          503
        );
      }

      const bodyResult = await readJsonBodyWithLimit(c, analyzeBodyLimitBytes);
      if (!bodyResult.ok) {
        return c.json(
          { error: bodyResult.error, code: bodyResult.code },
          bodyResult.status
        );
      }

      const parsed = AnalyzeRequestSchema.safeParse(bodyResult.data);
      if (!parsed.success) {
        return c.json(
          {
            error: parsed.error.issues[0]?.message ?? 'Reporte de escaneo inválido.',
            code: 'VALIDATION_ERROR',
            issues: parsed.error.issues
          },
          400
        );
      }

      try {
        const markdown = await runReportGenerator(parsed.data.report);
        return c.json(
          {
            markdown,
            generatedAt: new Date(nowFn()).toISOString()
          },
          200
        );
      } catch (err) {
        if (err instanceof LlmConfigError) {
          return c.json({ error: err.message, code: 'LLM_NOT_CONFIGURED' }, 503);
        }
        if (err instanceof LlmUpstreamError) {
          return c.json({ error: err.message, code: err.code }, err.statusCode);
        }
        return c.json(
          {
            error: 'No se pudo generar el informe ejecutivo con IA.',
            code: 'LLM_UPSTREAM_ERROR'
          },
          502
        );
      }
    }
  );

  app.get('/api/history', (c) => {
    const parsed = HistoryQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json(
        {
          error: parsed.error.issues[0]?.message ?? 'Parámetro limit inválido.',
          code: 'VALIDATION_ERROR',
          issues: parsed.error.issues
        },
        400
      );
    }

    const scans = fetchRecentScans(parsed.data.limit);
    return c.json({ scans }, 200);
  });

  // Register static /diff route before parameterized /:id so "diff" is never bound as an id.
  app.get('/api/history/diff', (c) => {
    const parsed = DiffQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json(
        {
          error: parsed.error.issues[0]?.message ?? 'Parámetros fromId y toId inválidos.',
          code: 'VALIDATION_ERROR',
          issues: parsed.error.issues
        },
        400
      );
    }

    try {
      const diff = compareScans(parsed.data.fromId, parsed.data.toId);
      return c.json(diff, 200);
    } catch (err) {
      if (err instanceof HistoryDiffError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }
  });

  app.get('/api/history/:id', (c) => {
    const parsed = IdParamSchema.safeParse({ id: c.req.param('id') });
    if (!parsed.success) {
      return c.json(
        {
          error: parsed.error.issues[0]?.message ?? 'Identificador de escaneo inválido.',
          code: 'VALIDATION_ERROR',
          issues: parsed.error.issues
        },
        400
      );
    }

    const scan = fetchScanById(parsed.data.id);
    if (!scan) {
      return c.json(
        {
          error: 'Escaneo no encontrado en el historial.',
          code: 'NOT_FOUND'
        },
        404
      );
    }

    return c.json(scan, 200);
  });

  app.notFound((c) =>
    c.json(
      {
        error: 'Recurso no encontrado.',
        code: 'NOT_FOUND'
      },
      404
    )
  );

  app.onError((err, c) => {
    if (err instanceof HTTPException) {
      return c.json(
        {
          error: err.message || 'Error en la petición HTTP.',
          code: err.status === 413 ? 'PAYLOAD_TOO_LARGE' : 'HTTP_ERROR'
        },
        err.status
      );
    }

    return c.json(
      {
        error: 'Error interno del servidor.',
        code: 'INTERNAL_ERROR'
      },
      500
    );
  });

  return app;
}

export const app = createApp();

export default {
  port: parsePort(process.env.PORT),
  fetch: app.fetch
};
