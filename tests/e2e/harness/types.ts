export type TierId = 1 | 2 | 3 | 4;

export type FeatureId =
  | "F1"
  | "F2"
  | "F3"
  | "F4"
  | "F5"
  | "F6"
  | "F7"
  | "F8"
  | "F9"
  | "F10"
  | "F11"
  | "F12"
  | "F13"
  | "F14"
  | "F15"
  | "F16"
  | "F17";

export const ALL_FEATURES: readonly FeatureId[] = [
  "F1",
  "F2",
  "F3",
  "F4",
  "F5",
  "F6",
  "F7",
  "F8",
  "F9",
  "F10",
  "F11",
  "F12",
  "F13",
  "F14",
  "F15",
  "F16",
  "F17",
];

export type TestStatus = "passed" | "failed" | "skipped";

export type TestSurface = "api" | "cli" | "docs" | "ui" | "fullstack";

export interface E2ETestMeta {
  id: string;
  tier: TierId;
  features: FeatureId[];
  surface: TestSurface;
  title: string;
}

export interface E2ETestResult extends E2ETestMeta {
  status: TestStatus;
  durationMs: number;
  evidence?: string;
  error?: string | null;
}

export interface NetworkCapabilities {
  dnsAvailable: boolean;
  httpsAvailable: boolean;
  exampleComIps: string[];
  details: string[];
}

export interface ScanReportShape {
  id?: number;
  domain: string;
  scannedAt: string;
  riskScore: number;
  riskLevel: "low" | "medium" | "high" | "critical";
  warnings: string[];
  crt: {
    subdomains: string[];
    total: number;
  };
  dns: {
    a: string[];
    aaaa: string[];
    mx: { exchange: string; priority: number }[];
    ns: string[];
    txt: string[];
    spf: {
      present: boolean;
      record: string | null;
      policy: "strict" | "softfail" | "neutral" | "permissive" | "missing";
      detail: string;
    };
    dmarc: {
      present: boolean;
      record: string | null;
      policy: "reject" | "quarantine" | "none" | "missing";
      detail: string;
    };
  };
  http: {
    url: string;
    statusCode: number | null;
    headers: {
      name: string;
      present: boolean;
      value: string | null;
      severity: "high" | "medium" | "low";
      recommendation: string;
    }[];
    exposedStack: {
      server: string | null;
      poweredBy: string | null;
    };
    missingCount: number;
  };
  diff?: {
    previousScanAt: string;
    added: string[];
    removed: string[];
  } | null;
}

export interface HistorySummaryItem {
  id: number;
  domain: string;
  scannedAt: string;
  riskScore: number;
  riskLevel: "low" | "medium" | "high" | "critical";
  subdomainCount: number;
}

export interface DiffResponseShape {
  domain: string;
  fromId: number;
  toId: number;
  fromScannedAt: string;
  toScannedAt: string;
  added: string[];
  removed: string[];
}

export interface UiRunnerJsonReport {
  runner: string;
  playwrightVersion: string;
  browserVersion: string;
  durationMs: number;
  summary: {
    total: number;
    passed: number;
    failed: number;
    skipped: number;
    byTier: Record<string, { total: number; passed: number; failed: number; skipped?: number }>;
    byFeature: Record<string, { tier1: number; tier2: number; tier3?: number; tier4?: number }>;
  };
  results: Array<{
    id: string;
    tier: "tier1" | "tier2" | "tier3" | "tier4";
    features: FeatureId[];
    mode: string;
    title: string;
    status: TestStatus;
    durationMs: number;
    evidence?: string;
    error?: string | null;
  }>;
}
