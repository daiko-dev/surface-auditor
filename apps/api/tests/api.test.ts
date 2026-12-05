import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { generateExecutiveReport, LlmUpstreamError } from '../src/ai/report';
import { resetDbForTests } from '../src/db/history';
import { createApp } from '../src/index';
import { scanHttp, SECURITY_HEADERS } from '../src/scanners/http';
import {
  AnalyzeResponseSchema,
  DiffResponseSchema,
  HistoryListResponseSchema,
  ScanReportSchema,
  type DnsScanResult,
  type HttpScanResult,
  type ScanReport
} from '../src/schemas';
import { SsrfError } from '../src/security/ssrf';

const ENV_KEYS = [
  'DB_PATH',
  'LLM_API_KEY',
  'LLM_API_URL',
  'LLM_MODEL',
  'CORS_ORIGIN',
  'RATE_LIMIT_MAX',
  'RATE_LIMIT_WINDOW_MS',
  'TRUST_PROXY'
] as const;

const originalEnv: Record<string, string | undefined> = {};
for (const key of ENV_KEYS) {
  originalEnv[key] = process.env[key];
}

const tempDirs: string[] = [];

function makeTempDir(prefix = 'sa-api-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeDnsStub(): DnsScanResult {
  return {
    a: ['93.184.216.34'],
    aaaa: [],
    mx: [{ exchange: 'mail.example.com', priority: 10 }],
    ns: ['ns1.example.com'],
    txt: ['v=spf1 -all'],
    spf: {
      present: true,
      record: 'v=spf1 -all',
      policy: 'strict',
      detail: 'Política SPF estricta (-all).'
    },
    dmarc: {
      present: true,
      record: 'v=DMARC1; p=reject',
      policy: 'reject',
      detail: 'Política DMARC óptima (p=reject).'
    }
  };
}

function makeHttpStub(domain = 'example.com'): HttpScanResult {
  return {
    url: `https://${domain}/`,
    statusCode: 200,
    headers: SECURITY_HEADERS.map((spec) => ({
      name: spec.name,
      present: true,
      value: 'configured',
      severity: spec.severity,
      recommendation: spec.recommendation
    })),
    exposedStack: { server: null, poweredBy: null },
    missingCount: 0
  };
}

function makeSampleReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    domain: 'example.com',
    scannedAt: '2026-11-30T14:00:00.000Z',
    riskScore: 0,
    riskLevel: 'low',
    warnings: [],
    crt: { subdomains: ['api.example.com', 'www.example.com'], total: 2 },
    dns: makeDnsStub(),
    http: makeHttpStub(),
    ...overrides
  };
}

beforeEach(() => {
  resetDbForTests(':memory:');
});

afterEach(() => {
  resetDbForTests();
  for (const key of ENV_KEYS) {
    if (originalEnv[key] === undefined) delete process.env[key];
    else process.env[key] = originalEnv[key];
  }

  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('API module import hygiene, health, CORS, and security headers', () => {
  it('does not bind a listening port or create SQLite files when index.ts is imported', async () => {
    const emptyCwd = makeTempDir('sa-import-');
    const indexPath = resolve(import.meta.dir, '../src/index.ts');
    const probeServer = net.createServer();
    await new Promise<void>((resolveListen) =>
      probeServer.listen(0, '127.0.0.1', () => resolveListen())
    );
    const addr = probeServer.address();
    const freePort = addr && typeof addr !== 'string' ? addr.port : 49876;
    await new Promise<void>((resolveClose) => probeServer.close(() => resolveClose()));

    const envCopy: Record<string, string | undefined> = { ...process.env, PORT: String(freePort) };
    delete envCopy.DB_PATH;

    const proc = Bun.spawnSync(
      [
        process.execPath,
        '-e',
        `import { createApp } from ${JSON.stringify(indexPath)}; if (typeof createApp !== 'function') process.exit(2);`
      ],
      { cwd: emptyCwd, env: envCopy }
    );

    expect(proc.exitCode).toBe(0);
    expect(readdirSync(emptyCwd)).toEqual([]);

    const connected = await new Promise<boolean>((resolveConn) => {
      const sock = net.connect(freePort, '127.0.0.1');
      sock.once('connect', () => {
        sock.destroy();
        resolveConn(true);
      });
      sock.once('error', () => resolveConn(false));
    });
    expect(connected).toBe(false);
  });

  it('serves /health and /api/health with dynamic llmConfigured and secureHeaders', async () => {
    delete process.env.LLM_API_KEY;
    const app = createApp();

    const r1 = await app.request('/health');
    expect(r1.status).toBe(200);
    expect(r1.headers.get('x-content-type-options')).toBe('nosniff');
    expect(r1.headers.get('x-frame-options')).toBe('SAMEORIGIN');
    expect(r1.headers.get('referrer-policy')).toBe('no-referrer');
    const b1 = (await r1.json()) as {
      status: string;
      service: string;
      timestamp: string;
      llmConfigured: boolean;
    };
    expect(b1.status).toBe('ok');
    expect(b1.service).toBe('surface-auditor-api');
    expect(b1.llmConfigured).toBe(false);

    process.env.LLM_API_KEY = 'configured-secret';
    const r2 = await app.request('/api/health');
    expect(r2.status).toBe(200);
    const b2 = (await r2.json()) as { llmConfigured: boolean };
    expect(b2.llmConfigured).toBe(true);
  });

  it('enforces comma-separated CORS_ORIGIN allowlist, normalizes trailing slashes, and handles OPTIONS preflight', async () => {
    process.env.CORS_ORIGIN = 'http://localhost:5173/, https://console.example.com';
    const app = createApp({ rateLimitMax: 1 });

    const preflight = await app.request('/api/scan', {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://console.example.com',
        'Access-Control-Request-Method': 'POST'
      }
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe(
      'https://console.example.com'
    );
    expect(preflight.headers.get('vary')).toContain('Origin');

    const allowed = await app.request('/api/health', {
      headers: { Origin: 'http://localhost:5173' }
    });
    expect(allowed.status).toBe(200);
    expect(allowed.headers.get('access-control-allow-origin')).toBe('http://localhost:5173');

    const disallowed = await app.request('/api/health', {
      headers: { Origin: 'https://evil.example' }
    });
    expect(disallowed.status).toBe(200);
    expect(disallowed.headers.get('access-control-allow-origin')).toBeNull();
    expect(disallowed.headers.get('vary')).toContain('Origin');
  });
});

describe('API body limits, /api/scan, SSRF, partial failures, and SQLite diff integration', () => {
  it('enforces 413 PAYLOAD_TOO_LARGE on oversized /api/scan and /api/analyze requests', async () => {
    process.env.LLM_API_KEY = 'test-key';
    const app = createApp({
      generateExecutiveReport: async () => '## Resumen Ejecutivo\nOK'
    });

    const overScan = JSON.stringify({ domain: 'example.com', pad: 'x'.repeat(17 * 1024) });
    const scanRes = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: overScan
    });
    expect(scanRes.status).toBe(413);
    expect(await scanRes.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });

    // Spoofed small Content-Length header must still be caught by post-read byte check.
    const spoofedRes = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': '10' },
      body: overScan
    });
    expect(spoofedRes.status).toBe(413);
    expect(await spoofedRes.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });

    // Streamed oversized body without Content-Length must trigger hono/body-limit 413.
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(overScan));
        controller.close();
      }
    });
    const streamRes = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: stream
    });
    expect(streamRes.status).toBe(413);

    const largeValidAnalyze = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        report: makeSampleReport({
          crt: {
            subdomains: Array.from({ length: 5000 }, (_, i) => `sub-${i}.example.com`),
            total: 5000
          }
        })
      })
    });
    expect(largeValidAnalyze.status).toBe(200);

    const overAnalyze = await app.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        report: makeSampleReport(),
        pad: 'y'.repeat(1024 * 1024 + 512)
      })
    });
    expect(overAnalyze.status).toBe(413);
    expect(await overAnalyze.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
  });

  it('validates JSON/domains, normalizes IDNs before scanning, and maps SSRF errors including redirect SSRF to 422', async () => {
    let seenDomainInResolver = '';
    const app = createApp({
      validateAndResolveDomain: async (domain) => {
        seenDomainInResolver = domain;
        if (domain === 'internal.local') {
          throw new SsrfError('Dominio interno bloqueado', 'SSRF_BLOCKED');
        }
        if (domain === 'missing.invalid') {
          throw new SsrfError('No se pudo resolver DNS', 'DNS_RESOLUTION_FAILED');
        }
        return { domain, resolvedIps: ['93.184.216.34'] };
      },
      scanCrt: async () => ({ subdomains: [], total: 0 }),
      scanDns: async () => makeDnsStub(),
      scanHttp: async (domain, ips) => {
        if (domain === 'redirect-ssrf.example') {
          return scanHttp(domain, ips, {
            requestFn: async () => ({
              statusCode: 302,
              headers: { location: 'http://169.254.169.254/latest/meta-data/' }
            })
          });
        }
        return makeHttpStub(domain);
      }
    });

    const malformed = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{not-json'
    });
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toMatchObject({ code: 'VALIDATION_ERROR' });

    const invalidDomain = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: '127.0.0.1' })
    });
    expect(invalidDomain.status).toBe(400);
    expect(await invalidDomain.json()).toMatchObject({ code: 'VALIDATION_ERROR' });

    const idnRes = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'ESPAÑA.ES' })
    });
    expect(idnRes.status).toBe(200);
    expect(seenDomainInResolver).toBe('xn--espaa-rta.es');
    expect(((await idnRes.json()) as ScanReport).domain).toBe('xn--espaa-rta.es');

    const dnsFail = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'missing.invalid' })
    });
    expect(dnsFail.status).toBe(422);
    expect(await dnsFail.json()).toMatchObject({ code: 'DNS_RESOLUTION_FAILED' });

    const redirectSsrf = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'redirect-ssrf.example' })
    });
    expect(redirectSsrf.status).toBe(422);
    expect(await redirectSsrf.json()).toMatchObject({ code: 'SSRF_BLOCKED' });

    // Blocked redirect scan must not be persisted into history.
    const historyRes = await app.request('/api/history');
    const historyBody = (await historyRes.json()) as { scans: Array<{ domain: string }> };
    expect(historyBody.scans.some((s) => s.domain === 'redirect-ssrf.example')).toBe(false);
  });

  it('survives partial scanner failures via Promise.allSettled and protects SQLite diff history across crt.sh outages', async () => {
    let scanPhase = 1;
    let tick = 0;

    const app = createApp({
      now: () => Date.UTC(2026, 10, 28 + tick++, 12, 0, 0),
      validateAndResolveDomain: async (domain) => ({ domain, resolvedIps: ['93.184.216.34'] }),
      scanCrt: async () => {
        if (scanPhase === 1) {
          return { subdomains: ['a.example.com', 'b.example.com'], total: 2 };
        }
        if (scanPhase === 2) {
          throw new Error('crt.sh 503 rate limited');
        }
        return { subdomains: ['a.example.com', 'c.example.com'], total: 2 };
      },
      scanDns: async () => {
        if (scanPhase === 2) {
          throw new Error('DNS total failure');
        }
        return makeDnsStub();
      },
      scanHttp: async (domain) => {
        if (scanPhase === 2) {
          throw new Error('HTTP_TIMEOUT');
        }
        return makeHttpStub(domain);
      }
    });

    const r1 = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'example.com' })
    });
    expect(r1.status).toBe(200);
    const b1 = (await r1.json()) as ScanReport;
    expect(b1.id).toBe(1);
    expect(b1.diff).toBeNull();
    expect(ScanReportSchema.safeParse(b1).success).toBe(true);

    // Scan 2: all 3 scanners fail concurrently -> graceful fallback + crt_ok=0 + diff=null
    scanPhase = 2;
    const r2 = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'example.com' })
    });
    expect(r2.status).toBe(200);
    const b2 = (await r2.json()) as ScanReport;
    expect(b2.id).toBe(2);
    expect(b2.diff).toBeNull();
    expect(b2.warnings.length).toBeGreaterThanOrEqual(3);
    expect(b2.http.url).toBe('https://example.com/');
    expect(b2.http.statusCode).toBeNull();
    expect(b2.http.headers).toHaveLength(6);
    expect(b2.http.missingCount).toBe(0);
    expect(b2.riskScore).toBe(55);
    expect(b2.riskLevel).toBe('high');
    expect(ScanReportSchema.safeParse(b2).success).toBe(true);

    scanPhase = 3;
    const r3 = await app.request('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'example.com' })
    });
    expect(r3.status).toBe(200);
    const b3 = (await r3.json()) as ScanReport;
    expect(b3.id).toBe(3);
    expect(b3.diff).toEqual({
      previousScanAt: b1.scannedAt,
      added: ['c.example.com'],
      removed: ['b.example.com']
    });
    expect(ScanReportSchema.safeParse(b3).success).toBe(true);

    const listRes = await app.request('/api/history?limit=10');
    expect(listRes.status).toBe(200);
    const listJson = await listRes.json();
    expect(HistoryListResponseSchema.safeParse(listJson).success).toBe(true);

    const badLimit = await app.request('/api/history?limit=101');
    expect(badLimit.status).toBe(400);

    const byId = await app.request('/api/history/2');
    expect(byId.status).toBe(200);
    expect(ScanReportSchema.safeParse(await byId.json()).success).toBe(true);

    expect((await app.request('/api/history/0')).status).toBe(400);
    expect((await app.request('/api/history/999')).status).toBe(404);

    // /api/history/diff without query params must hit diff handler (DiffQuerySchema), not /:id.
    const missingDiffParams = await app.request('/api/history/diff');
    expect(missingDiffParams.status).toBe(400);
    const missingDiffBody = (await missingDiffParams.json()) as {
      code: string;
      issues?: Array<{ path?: string[] }>;
    };
    expect(missingDiffBody.code).toBe('VALIDATION_ERROR');
    expect(missingDiffBody.issues?.some((issue) => issue.path?.includes('fromId'))).toBe(true);

    const diffOk = await app.request('/api/history/diff?fromId=1&toId=3');
    expect(diffOk.status).toBe(200);
    const diffJson = await diffOk.json();
    expect(DiffResponseSchema.safeParse(diffJson).success).toBe(true);
    expect(diffJson).toMatchObject({
      domain: 'example.com',
      fromId: 1,
      toId: 3,
      added: ['c.example.com'],
      removed: ['b.example.com']
    });

    // Comparing with Scan 2 (crt_ok=0) returns 400 VALIDATION_ERROR; missing ID returns 404 NOT_FOUND.
    expect((await app.request('/api/history/diff?fromId=1&toId=2')).status).toBe(400);
    expect((await app.request('/api/history/diff?fromId=1&toId=999')).status).toBe(404);
  });
});

describe('API /api/analyze, error handlers, and bounded per-IP rate limiting', () => {
  it('enforces 503 when LLM_API_KEY is missing and maps 400, 502, 504, and 200 properly', async () => {
    delete process.env.LLM_API_KEY;
    const unconfiguredApp = createApp();

    const r503 = await unconfiguredApp.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    expect(r503.status).toBe(503);
    expect(await r503.json()).toMatchObject({ code: 'LLM_NOT_CONFIGURED' });

    process.env.LLM_API_KEY = 'valid-key';
    const timeoutApp = createApp({
      generateExecutiveReport: async () => {
        throw new LlmUpstreamError('Timeout', { code: 'LLM_TIMEOUT', isTimeout: true });
      }
    });
    const r504 = await timeoutApp.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ report: makeSampleReport() })
    });
    expect(r504.status).toBe(504);
    expect(await r504.json()).toMatchObject({ code: 'LLM_TIMEOUT' });

    const upstreamErrApp = createApp({
      generateExecutiveReport: async () => {
        throw new LlmUpstreamError('Bad gateway', { code: 'LLM_UPSTREAM_ERROR', isTimeout: false });
      }
    });
    const r502 = await upstreamErrApp.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ report: makeSampleReport() })
    });
    expect(r502.status).toBe(502);
    expect(await r502.json()).toMatchObject({ code: 'LLM_UPSTREAM_ERROR' });

    const r400 = await upstreamErrApp.request('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ report: { domain: 'example.com' } })
    });
    expect(r400.status).toBe(400);
    expect(await r400.json()).toMatchObject({ code: 'VALIDATION_ERROR' });

    const llmServer = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      fetch() {
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: '## Resumen Ejecutivo\nSin hallazgos críticos.' } }]
          }),
          { status: 200 }
        );
      }
    });

    try {
      process.env.LLM_API_URL = `http://127.0.0.1:${llmServer.port}/v1/chat/completions`;
      const liveApp = createApp({
        generateExecutiveReport: (report) => generateExecutiveReport(report)
      });
      const r200 = await liveApp.request('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report: makeSampleReport() })
      });
      expect(r200.status).toBe(200);
      const body200 = await r200.json();
      expect(AnalyzeResponseSchema.safeParse(body200).success).toBe(true);
    } finally {
      llmServer.stop(true);
    }
  });

  it('returns sanitized JSON 404 and 500 with CORS and security headers intact', async () => {
    const app = createApp({
      listRecentScans: () => {
        throw new Error('secret database file path /var/private/internal.sqlite');
      }
    });

    const notFound = await app.request('/api/non-existent', {
      headers: { Origin: 'http://localhost:5173' }
    });
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get('access-control-allow-origin')).toBe('http://localhost:5173');
    expect(notFound.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await notFound.json()).toMatchObject({ code: 'NOT_FOUND' });

    const serverErr = await app.request('/api/history', {
      headers: { Origin: 'http://localhost:5173' }
    });
    expect(serverErr.status).toBe(500);
    expect(serverErr.headers.get('access-control-allow-origin')).toBe('http://localhost:5173');
    const errBody = (await serverErr.json()) as { error: string; code: string };
    expect(errBody.code).toBe('INTERNAL_ERROR');
    expect(errBody.error).not.toContain('/var/private/internal.sqlite');
  });

  it('enforces per-IP rate limits, ignores spoofed headers when TRUST_PROXY=false, resets window, and evicts oldest entries', async () => {
    let currentTime = 1_700_000_000_000;
    process.env.RATE_LIMIT_MAX = '2';
    process.env.RATE_LIMIT_WINDOW_MS = '5000';
    process.env.TRUST_PROXY = 'false';

    const app = createApp({
      now: () => currentTime,
      validateAndResolveDomain: async (domain) => ({ domain, resolvedIps: ['93.184.216.34'] }),
      scanCrt: async () => ({ subdomains: [], total: 0 }),
      scanDns: async () => makeDnsStub(),
      scanHttp: async (domain) => makeHttpStub(domain),
      generateExecutiveReport: async () => '## Resumen Ejecutivo\nOK'
    });

    const postScan = (ipHeader?: string) =>
      app.request('/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(ipHeader ? { 'X-Forwarded-For': ipHeader } : {})
        },
        body: JSON.stringify({ domain: 'example.com' })
      });

    expect((await postScan('203.0.113.10')).status).toBe(200);
    // Spoofing another X-Forwarded-For while TRUST_PROXY=false shares the same client bucket.
    const second = await app.request('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.20'
      },
      body: JSON.stringify({ report: makeSampleReport() })
    });
    expect(second.status).toBe(200);

    const limited = await postScan('203.0.113.30');
    expect(limited.status).toBe(429);
    const retryAfter = Number.parseInt(limited.headers.get('retry-after') ?? '0', 10);
    expect(retryAfter).toBeGreaterThanOrEqual(1);
    expect(limited.headers.get('x-ratelimit-remaining')).toBe('0');
    expect(await limited.json()).toMatchObject({ code: 'RATE_LIMITED', retryAfter });

    expect((await app.request('/health')).status).toBe(200);
    expect((await app.request('/api/health')).status).toBe(200);
    expect((await app.request('/api/history')).status).toBe(200);
    expect(
      (
        await app.request('/api/scan', {
          method: 'OPTIONS',
          headers: { Origin: 'http://localhost:5173', 'Access-Control-Request-Method': 'POST' }
        })
      ).status
    ).toBe(204);

    currentTime += 5001;
    expect((await postScan()).status).toBe(200);

    const boundedApp = createApp({
      now: () => currentTime,
      trustProxy: true,
      rateLimitMax: 1,
      rateLimitWindowMs: 60_000,
      rateLimitMaxEntries: 3,
      validateAndResolveDomain: async (domain) => ({ domain, resolvedIps: ['93.184.216.34'] }),
      scanCrt: async () => ({ subdomains: [], total: 0 }),
      scanDns: async () => makeDnsStub(),
      scanHttp: async (domain) => makeHttpStub(domain)
    });

    const scanAs = (ip: string, useRealIp = false) =>
      boundedApp.request('/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(useRealIp ? { 'X-Real-IP': ip } : { 'X-Forwarded-For': ip })
        },
        body: JSON.stringify({ domain: 'example.com' })
      });

    expect((await scanAs('198.51.100.1')).status).toBe(200);
    expect((await scanAs('198.51.100.1')).status).toBe(429);
    expect((await scanAs('198.51.100.2', true)).status).toBe(200);
    expect((await scanAs('198.51.100.3')).status).toBe(200);
    // Inserting a 4th IP when maxEntries=3 evicts the oldest key (198.51.100.1).
    expect((await scanAs('198.51.100.4')).status).toBe(200);
    expect((await scanAs('198.51.100.1')).status).toBe(200);

    // Expired-first eviction must preserve active blocks while reclaiming expired slots.
    let windowClock = 1_700_000_000_000;
    const expiredFirstApp = createApp({
      now: () => windowClock,
      trustProxy: true,
      rateLimitMax: 1,
      rateLimitWindowMs: 1_000,
      rateLimitMaxEntries: 2,
      validateAndResolveDomain: async (domain) => ({ domain, resolvedIps: ['93.184.216.34'] }),
      scanCrt: async () => ({ subdomains: [], total: 0 }),
      scanDns: async () => makeDnsStub(),
      scanHttp: async (domain) => makeHttpStub(domain)
    });

    const hitIp = (ip: string) =>
      expiredFirstApp.request('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip },
        body: JSON.stringify({ domain: 'example.com' })
      });

    expect((await hitIp('198.51.100.10')).status).toBe(200);
    windowClock += 600;
    expect((await hitIp('198.51.100.11')).status).toBe(200);
    // Advance so .10 is expired (1000ms passed) while .11 is still active (only 500ms passed).
    windowClock += 500;
    expect((await hitIp('198.51.100.12')).status).toBe(200);
    // .11 must still be rate limited because expired .10 was evicted before active .11.
    expect((await hitIp('198.51.100.11')).status).toBe(429);
  });

  it('extracts socket client IP via getConnInfo under live Bun.serve and enforces rate limit', async () => {
    const app = createApp({
      rateLimitMax: 1,
      rateLimitWindowMs: 60_000,
      validateAndResolveDomain: async (domain) => ({ domain, resolvedIps: ['93.184.216.34'] }),
      scanCrt: async () => ({ subdomains: [], total: 0 }),
      scanDns: async () => makeDnsStub(),
      scanHttp: async (domain) => makeHttpStub(domain)
    });

    const server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      fetch: app.fetch
    });

    try {
      const baseUrl = `http://127.0.0.1:${server.port}`;
      const r1 = await fetch(`${baseUrl}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: 'example.com' })
      });
      expect(r1.status).toBe(200);

      const r2 = await fetch(`${baseUrl}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: 'example.com' })
      });
      expect(r2.status).toBe(429);
      expect(await r2.json()).toMatchObject({ code: 'RATE_LIMITED' });
    } finally {
      server.stop(true);
    }
  });
});
