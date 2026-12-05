import type { DiffResponseShape, HistorySummaryItem, ScanReportShape } from "./types.ts";

export const EXPECTED_SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "permissions-policy",
  "referrer-policy",
] as const;

export const RISK_LEVELS = ["low", "medium", "high", "critical"] as const;
export const SPF_POLICIES = ["strict", "softfail", "neutral", "permissive", "missing"] as const;
export const DMARC_POLICIES = ["reject", "quarantine", "none", "missing"] as const;

export class E2EAssertionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "E2EAssertionError";
  }
}

export class E2ESkipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "E2ESkipError";
  }
}

export function fail(message: string): never {
  throw new E2EAssertionError(message);
}

export function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new E2EAssertionError(message);
  }
}

export function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new E2EAssertionError(
      `${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`
    );
  }
}

export function assertDeepEqual(actual: unknown, expected: unknown, message: string): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) {
    throw new E2EAssertionError(`${message}: expected ${e}, got ${a}`);
  }
}

export function assertIsoTimestamp(value: unknown, label: string): void {
  assert(typeof value === "string" && value.length >= 10, `${label} must be an ISO string`);
  const parsed = Date.parse(value);
  assert(!Number.isNaN(parsed), `${label} is not a parseable ISO-8601 timestamp: ${value}`);
}

export function assertNoEmDash(text: string, label: string): void {
  assert(
    !text.includes("\u2014"),
    `${label} contains forbidden em dash (U+2014)`
  );
}

export function assertNoLeakedSecretsOrStack(
  text: string,
  secrets: string[] = [],
  label = "response"
): void {
  for (const s of secrets) {
    assert(!text.includes(s), `${label} leaked secret token`);
  }
  const internalApiPath = ["apps", "api", "src"].join("/");
  const internalWebPath = ["apps", "web", "src"].join("/");
  assert(
    !text.includes(internalApiPath) && !text.includes(internalWebPath),
    `${label} leaked internal source path`
  );
  assert(
    !/\n\s+at\s+\S+\s+\(.*:\d+:\d+\)/.test(text),
    `${label} leaked stack trace`
  );
}

export function assertHealthPayload(
  payload: unknown,
  expectedLlmConfigured?: boolean
): void {
  assert(payload && typeof payload === "object", "Health payload must be an object");
  const obj = payload as Record<string, unknown>;
  assertEqual(obj.status, "ok", "Health status");
  assertEqual(obj.service, "surface-auditor-api", "Health service");
  assertIsoTimestamp(obj.timestamp, "Health timestamp");
  assert(typeof obj.llmConfigured === "boolean", "Health llmConfigured must be boolean");
  if (expectedLlmConfigured !== undefined) {
    assertEqual(obj.llmConfigured, expectedLlmConfigured, "Health llmConfigured mismatch");
  }
}

export function assertScanReport(
  payload: unknown,
  options: { requireId?: boolean } = {}
): asserts payload is ScanReportShape {
  assert(payload && typeof payload === "object", "ScanReport must be an object");
  const r = payload as Record<string, unknown>;

  if (options.requireId) {
    assert(
      typeof r.id === "number" && Number.isInteger(r.id) && r.id > 0,
      `ScanReport.id must be positive integer, got ${String(r.id)}`
    );
  } else if (r.id !== undefined) {
    assert(
      typeof r.id === "number" && Number.isInteger(r.id) && r.id > 0,
      `ScanReport.id must be positive integer when present`
    );
  }

  assert(
    typeof r.domain === "string" &&
      r.domain.length >= 4 &&
      r.domain === r.domain.trim().toLowerCase(),
    `ScanReport.domain must be normalized lowercase hostname, got ${String(r.domain)}`
  );
  assertIsoTimestamp(r.scannedAt, "ScanReport.scannedAt");
  assert(
    typeof r.riskScore === "number" &&
      Number.isInteger(r.riskScore) &&
      r.riskScore >= 0 &&
      r.riskScore <= 100,
    `ScanReport.riskScore must be integer 0..100, got ${String(r.riskScore)}`
  );
  assert(
    typeof r.riskLevel === "string" &&
      (RISK_LEVELS as readonly string[]).includes(r.riskLevel),
    `ScanReport.riskLevel invalid: ${String(r.riskLevel)}`
  );
  assert(
    Array.isArray(r.warnings) && r.warnings.every((w) => typeof w === "string"),
    "ScanReport.warnings must be string[]"
  );

  // CT assertions
  assert(r.crt && typeof r.crt === "object", "ScanReport.crt must be object");
  const crt = r.crt as Record<string, unknown>;
  assert(
    Array.isArray(crt.subdomains) && crt.subdomains.every((s) => typeof s === "string"),
    "crt.subdomains must be string[]"
  );
  assertEqual(crt.total, crt.subdomains.length, "crt.total must match crt.subdomains.length");
  for (const sub of crt.subdomains as string[]) {
    assert(!sub.includes("*"), `crt.subdomains must not contain wildcard '*': ${sub}`);
    assertEqual(sub, sub.toLowerCase(), `crt.subdomain must be lowercase: ${sub}`);
  }

  // DNS assertions
  assert(r.dns && typeof r.dns === "object", "ScanReport.dns must be object");
  const dns = r.dns as Record<string, unknown>;
  for (const key of ["a", "aaaa", "ns", "txt"]) {
    assert(
      Array.isArray(dns[key]) && (dns[key] as unknown[]).every((v) => typeof v === "string"),
      `dns.${key} must be string[]`
    );
  }
  assert(Array.isArray(dns.mx), "dns.mx must be array");
  for (const mx of dns.mx as unknown[]) {
    assert(mx && typeof mx === "object", "dns.mx entry must be object");
    const mxObj = mx as Record<string, unknown>;
    assert(typeof mxObj.exchange === "string", "dns.mx.exchange must be string");
    assert(typeof mxObj.priority === "number", "dns.mx.priority must be number");
  }

  assert(dns.spf && typeof dns.spf === "object", "dns.spf must be object");
  const spf = dns.spf as Record<string, unknown>;
  assert(typeof spf.present === "boolean", "dns.spf.present must be boolean");
  assert(
    spf.record === null || typeof spf.record === "string",
    "dns.spf.record must be string|null"
  );
  assert(
    typeof spf.policy === "string" &&
      (SPF_POLICIES as readonly string[]).includes(spf.policy),
    `dns.spf.policy invalid: ${String(spf.policy)}`
  );
  assert(typeof spf.detail === "string", "dns.spf.detail must be string");

  assert(dns.dmarc && typeof dns.dmarc === "object", "dns.dmarc must be object");
  const dmarc = dns.dmarc as Record<string, unknown>;
  assert(typeof dmarc.present === "boolean", "dns.dmarc.present must be boolean");
  assert(
    dmarc.record === null || typeof dmarc.record === "string",
    "dns.dmarc.record must be string|null"
  );
  assert(
    typeof dmarc.policy === "string" &&
      (DMARC_POLICIES as readonly string[]).includes(dmarc.policy),
    `dns.dmarc.policy invalid: ${String(dmarc.policy)}`
  );
  assert(typeof dmarc.detail === "string", "dns.dmarc.detail must be string");

  // HTTP assertions
  assert(r.http && typeof r.http === "object", "ScanReport.http must be object");
  const http = r.http as Record<string, unknown>;
  assert(typeof http.url === "string" && http.url.startsWith("http"), "http.url must start with http");
  assert(
    http.statusCode === null ||
      (typeof http.statusCode === "number" && http.statusCode >= 100 && http.statusCode <= 599),
    `http.statusCode invalid: ${String(http.statusCode)}`
  );
  assert(Array.isArray(http.headers), "http.headers must be array");
  assertEqual(http.headers.length, 6, "http.headers must contain 6 OWASP headers");

  const seenHeaders = new Set<string>();
  let computedMissing = 0;
  for (const h of http.headers as unknown[]) {
    assert(h && typeof h === "object", "http.headers entry must be object");
    const ho = h as Record<string, unknown>;
    assert(typeof ho.name === "string", "header.name must be string");
    const norm = ho.name.toLowerCase();
    assert(
      (EXPECTED_SECURITY_HEADERS as readonly string[]).includes(norm),
      `Unexpected security header: ${ho.name}`
    );
    seenHeaders.add(norm);
    assert(typeof ho.present === "boolean", `header ${ho.name} present must be boolean`);
    if (!ho.present) computedMissing += 1;
    assert(
      ho.value === null || typeof ho.value === "string",
      `header ${ho.name} value must be string|null`
    );
    assert(
      ho.severity === "high" || ho.severity === "medium" || ho.severity === "low",
      `header ${ho.name} severity invalid: ${String(ho.severity)}`
    );
    assert(
      typeof ho.recommendation === "string" && ho.recommendation.length > 0,
      `header ${ho.name} recommendation must be non-empty`
    );
  }
  assertEqual(seenHeaders.size, 6, "http.headers must contain 6 distinct OWASP headers");
  assert(
    typeof http.missingCount === "number" &&
      Number.isInteger(http.missingCount) &&
      http.missingCount >= 0 &&
      http.missingCount <= 6,
    `http.missingCount invalid: ${String(http.missingCount)}`
  );
  if (http.statusCode !== null) {
    assertEqual(http.missingCount, computedMissing, "http.missingCount must match missing headers");
  }

  assert(http.exposedStack && typeof http.exposedStack === "object", "http.exposedStack must be object");
  const stack = http.exposedStack as Record<string, unknown>;
  assert(
    stack.server === null || typeof stack.server === "string",
    "http.exposedStack.server must be string|null"
  );
  assert(
    stack.poweredBy === null || typeof stack.poweredBy === "string",
    "http.exposedStack.poweredBy must be string|null"
  );

  // Diff optional assertions
  if (r.diff !== undefined && r.diff !== null) {
    assert(typeof r.diff === "object", "ScanReport.diff must be object or null");
    const d = r.diff as Record<string, unknown>;
    assertIsoTimestamp(d.previousScanAt, "diff.previousScanAt");
    assert(
      Array.isArray(d.added) && d.added.every((x) => typeof x === "string"),
      "diff.added must be string[]"
    );
    assert(
      Array.isArray(d.removed) && d.removed.every((x) => typeof x === "string"),
      "diff.removed must be string[]"
    );
  }
}

export function assertScoringConsistency(report: ScanReportShape): void {
  const { riskScore, riskLevel, dns, http } = report;
  assert(Number.isInteger(riskScore) && riskScore >= 0 && riskScore <= 100, "Score bounds");
  if (riskScore < 25) {
    assert(riskLevel === "low" || riskLevel === "medium", `Unexpected riskLevel ${riskLevel} for score ${riskScore}`);
  }
  if (riskScore >= 75) {
    assert(riskLevel === "critical" || riskLevel === "high", `Unexpected riskLevel ${riskLevel} for score ${riskScore}`);
  }
  // When HTTP target is unreachable (statusCode === null), missing HTTP headers should not inflate score
  if (
    http.statusCode === null &&
    dns.spf.policy === "strict" &&
    dns.dmarc.policy === "reject" &&
    http.exposedStack.server === null &&
    http.exposedStack.poweredBy === null
  ) {
    assert(
      riskScore <= 15,
      `Unreachable HTTP with strict email should not inflate riskScore (got ${riskScore})`
    );
  }
  if (
    http.statusCode === null &&
    http.exposedStack.server === null &&
    http.exposedStack.poweredBy === null
  ) {
    assert(
      riskScore <= 55,
      `Unreachable HTTP without exposed stack must not inflate beyond email max 40 + unreachable penalty 15 (got ${riskScore})`
    );
  }
}

export function assertHistoryListPayload(payload: unknown): HistorySummaryItem[] {
  assert(payload && typeof payload === "object", "History response must be object");
  const obj = payload as Record<string, unknown>;
  assert(Array.isArray(obj.scans), "History response must include scans array");
  for (const item of obj.scans as unknown[]) {
    assert(item && typeof item === "object", "History item must be object");
    const s = item as Record<string, unknown>;
    assert(typeof s.id === "number" && Number.isInteger(s.id) && s.id > 0, "History item.id invalid");
    assert(typeof s.domain === "string" && s.domain.length > 0, "History item.domain invalid");
    assertIsoTimestamp(s.scannedAt, "History item.scannedAt");
    assert(
      typeof s.riskScore === "number" && s.riskScore >= 0 && s.riskScore <= 100,
      "History item.riskScore invalid"
    );
    assert(
      typeof s.riskLevel === "string" && (RISK_LEVELS as readonly string[]).includes(s.riskLevel),
      "History item.riskLevel invalid"
    );
    assert(
      typeof s.subdomainCount === "number" && Number.isInteger(s.subdomainCount) && s.subdomainCount >= 0,
      "History item.subdomainCount invalid"
    );
  }
  return obj.scans as HistorySummaryItem[];
}

export function assertDiffPayload(payload: unknown): DiffResponseShape {
  assert(payload && typeof payload === "object", "Diff response must be object");
  const d = payload as Record<string, unknown>;
  assert(typeof d.domain === "string" && d.domain.length > 0, "Diff.domain invalid");
  assert(typeof d.fromId === "number" && Number.isInteger(d.fromId) && d.fromId > 0, "Diff.fromId invalid");
  assert(typeof d.toId === "number" && Number.isInteger(d.toId) && d.toId > 0, "Diff.toId invalid");
  assertIsoTimestamp(d.fromScannedAt, "Diff.fromScannedAt");
  assertIsoTimestamp(d.toScannedAt, "Diff.toScannedAt");
  assert(Array.isArray(d.added) && d.added.every((x) => typeof x === "string"), "Diff.added invalid");
  assert(Array.isArray(d.removed) && d.removed.every((x) => typeof x === "string"), "Diff.removed invalid");
  return d as unknown as DiffResponseShape;
}

export function assertErrorCode(
  status: number,
  body: unknown,
  allowedStatuses: number[],
  allowedCodes: string[],
  context: string
): void {
  assert(
    allowedStatuses.includes(status),
    `${context}: expected HTTP ${allowedStatuses.join("/")}, got ${status} (body=${JSON.stringify(body)})`
  );
  assert(body && typeof body === "object", `${context}: error body must be JSON object`);
  const obj = body as Record<string, unknown>;
  assert(
    typeof obj.error === "string" && obj.error.length > 0,
    `${context}: error.error must be non-empty string`
  );
  assert(
    typeof obj.code === "string" && allowedCodes.includes(obj.code),
    `${context}: expected error code ${allowedCodes.join("/")}, got ${String(obj.code)}`
  );
}

export function makeValidScanReportFixture(
  overrides: Partial<ScanReportShape> = {}
): ScanReportShape {
  const base: ScanReportShape = {
    id: 1,
    domain: "example.com",
    scannedAt: new Date().toISOString(),
    riskScore: 0,
    riskLevel: "low",
    warnings: [],
    crt: {
      subdomains: [],
      total: 0,
    },
    dns: {
      a: ["93.184.216.34"],
      aaaa: [],
      mx: [],
      ns: ["a.iana-servers.net"],
      txt: ["v=spf1 -all"],
      spf: {
        present: true,
        record: "v=spf1 -all",
        policy: "strict",
        detail: "Política SPF estricta (-all).",
      },
      dmarc: {
        present: true,
        record: "v=DMARC1; p=reject;",
        policy: "reject",
        detail: "Política DMARC restrictiva (p=reject).",
      },
    },
    http: {
      url: "https://example.com",
      statusCode: 200,
      headers: [
        {
          name: "strict-transport-security",
          present: true,
          value: "max-age=31536000",
          severity: "high",
          recommendation: "Mantener max-age >= 31536000.",
        },
        {
          name: "content-security-policy",
          present: true,
          value: "default-src 'self'",
          severity: "high",
          recommendation: "Evitar unsafe-inline.",
        },
        {
          name: "x-frame-options",
          present: true,
          value: "DENY",
          severity: "medium",
          recommendation: "Mantener DENY o SAMEORIGIN.",
        },
        {
          name: "x-content-type-options",
          present: true,
          value: "nosniff",
          severity: "medium",
          recommendation: "Mantener nosniff.",
        },
        {
          name: "permissions-policy",
          present: true,
          value: "geolocation=()",
          severity: "low",
          recommendation: "Restringir APIs de navegador.",
        },
        {
          name: "referrer-policy",
          present: true,
          value: "strict-origin-when-cross-origin",
          severity: "low",
          recommendation: "Limitar fuga de Referer.",
        },
      ],
      exposedStack: {
        server: null,
        poweredBy: null,
      },
      missingCount: 0,
    },
    diff: null,
  };
  return { ...base, ...overrides };
}
