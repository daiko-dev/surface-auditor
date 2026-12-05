import {
  assert,
  assertErrorCode,
  assertScanReport,
  E2ESkipError,
  makeValidScanReportFixture,
} from "../harness/assertions.ts";
import type { MockSuite } from "../harness/mocks.ts";
import type { ApiServerHandle, WebServerHandle } from "../harness/servers.ts";
import type {
  E2ETestMeta,
  E2ETestResult,
  NetworkCapabilities,
  ScanReportShape,
} from "../harness/types.ts";

export { E2ESkipError };

export function skipTest(reason: string): never {
  throw new E2ESkipError(reason);
}

export function requireDns(ctx: SharedApiSuiteContext, contextLabel: string): void {
  if (!ctx.network.dnsAvailable) {
    throw new E2ESkipError(`OS DNS unavailable: ${contextLabel}`);
  }
}

export function requireHttps(ctx: SharedApiSuiteContext, contextLabel: string): void {
  requireDns(ctx, contextLabel);
  if (!ctx.network.httpsAvailable) {
    throw new E2ESkipError(`Outbound HTTPS unavailable: ${contextLabel}`);
  }
}

export interface SharedApiSuiteContext {
  network: NetworkCapabilities;
  mocks: MockSuite;
  mainApi: ApiServerHandle;
  mainWeb: WebServerHandle;
  noKeyApi: ApiServerHandle;
  cachedExampleScan?: ScanReportShape;
}

export interface ApiSuiteCase {
  meta: E2ETestMeta;
  run: (ctx: SharedApiSuiteContext) => Promise<string>;
}

export async function runCases(
  cases: ApiSuiteCase[],
  ctx: SharedApiSuiteContext
): Promise<E2ETestResult[]> {
  const results: E2ETestResult[] = [];
  for (const tc of cases) {
    const start = Date.now();
    try {
      ctx.mocks.resetAll();
      const evidence = await tc.run(ctx);
      results.push({
        ...tc.meta,
        status: "passed",
        durationMs: Date.now() - start,
        evidence,
        error: null,
      });
    } catch (err) {
      if (err instanceof E2ESkipError) {
        results.push({
          ...tc.meta,
          status: "skipped",
          durationMs: Date.now() - start,
          evidence: err.message,
          error: null,
        });
      } else {
        const message = err instanceof Error ? err.message : String(err);
        results.push({
          ...tc.meta,
          status: "failed",
          durationMs: Date.now() - start,
          error: message,
        });
      }
    } finally {
      ctx.mocks.resetAll();
    }
  }
  return results;
}

export async function httpJson(
  url: string,
  init: RequestInit = {}
): Promise<{ status: number; headers: Headers; text: string; json: unknown }> {
  const res = await fetch(url, init);
  const text = await res.text();
  let json: unknown = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

export async function postScan(
  apiUrl: string,
  domain: string
): Promise<{ status: number; headers: Headers; text: string; json: unknown }> {
  return httpJson(`${apiUrl}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain }),
  });
}

export async function postAnalyze(
  apiUrl: string,
  report: unknown
): Promise<{ status: number; headers: Headers; text: string; json: unknown }> {
  return httpJson(`${apiUrl}/api/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ report }),
  });
}

export async function getOrCreateValidScanReport(
  ctx: SharedApiSuiteContext
): Promise<ScanReportShape> {
  if (ctx.cachedExampleScan) return ctx.cachedExampleScan;
  if (!ctx.network.dnsAvailable) {
    return makeValidScanReportFixture();
  }
  const res = await postScan(ctx.mainApi.url, "example.com");
  assert(res.status === 200, `Expected 200 scanning example.com, got ${res.status}: ${res.text}`);
  assertScanReport(res.json, { requireId: true });
  ctx.cachedExampleScan = res.json;
  return res.json;
}

export function assertScanSuccessOrSkip(
  ctx: SharedApiSuiteContext,
  res: { status: number; text: string; json: unknown },
  domain: string
): asserts res is { status: number; text: string; json: ScanReportShape } {
  if (!ctx.network.dnsAvailable) {
    assertErrorCode(
      res.status,
      res.json,
      [422],
      ["DNS_RESOLUTION_FAILED"],
      `Offline DNS scan for ${domain}`
    );
    throw new E2ESkipError(`OS DNS unavailable for live scan of ${domain}`);
  }
  assert(
    res.status === 200,
    `POST /api/scan ${domain} expected 200, got ${res.status}: ${res.text}`
  );
  assertScanReport(res.json, { requireId: true });
}

export function assertScanSuccessOrOfflineDns422(
  ctx: SharedApiSuiteContext,
  res: { status: number; text: string; json: unknown },
  domain: string
): res is { status: number; text: string; json: ScanReportShape } {
  if (!ctx.network.dnsAvailable) {
    assertErrorCode(
      res.status,
      res.json,
      [422],
      ["DNS_RESOLUTION_FAILED"],
      `Offline DNS control scan for ${domain}`
    );
    return false;
  }
  assert(
    res.status === 200,
    `POST /api/scan ${domain} expected 200, got ${res.status}: ${res.text}`
  );
  assertScanReport(res.json, { requireId: true });
  return true;
}

export function isAllowedUntrackedDoc(porcelainLine: string): boolean {
  const trimmed = porcelainLine.trim();
  return (
    trimmed === "?? PROJECT.md" ||
    trimmed === "?? TEST_INFRA.md" ||
    trimmed === "?? TEST_READY.md"
  );
}
