import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  assert,
  assertEqual,
  assertErrorCode,
  assertHealthPayload,
  assertNoEmDash,
  assertScanReport,
  assertScoringConsistency,
  E2EAssertionError,
  E2ESkipError,
  makeValidScanReportFixture,
} from "./assertions.ts";
import { MockSuite } from "./mocks.ts";
import { allocateFreePorts } from "./ports.ts";
import { REPO_ROOT, runCli } from "./servers.ts";
import { createTempDbDir } from "./tempdb.ts";
import { runCases, type SharedApiSuiteContext } from "../suites/helpers.ts";

export interface SelfTestCheckResult {
  name: string;
  ok: boolean;
  durationMs: number;
  detail: string;
}

export interface SelfTestSummary {
  ok: boolean;
  checks: SelfTestCheckResult[];
}

function collectE2EFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectE2EFiles(full));
    } else if (name.endsWith(".ts") || name.endsWith(".py")) {
      out.push(full);
    }
  }
  return out;
}

function resolveContrastScript(): string {
  const fromEnv = process.env.CONTRAST_CHECK_SCRIPT?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  return join(homedir(), ".gemini/skills/antislop-human/contrast-check.py");
}

async function runCheck(
  name: string,
  fn: () => Promise<string>
): Promise<SelfTestCheckResult> {
  const start = Date.now();
  try {
    const detail = await fn();
    return { name, ok: true, durationMs: Date.now() - start, detail };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { name, ok: false, durationMs: Date.now() - start, detail };
  }
}

export async function runSelfTest(): Promise<SelfTestSummary> {
  const checks: SelfTestCheckResult[] = [];

  checks.push(
    await runCheck("tsc-noEmit", async () => {
      const tscBin = join(REPO_ROOT, "node_modules/.bin/tsc");
      const res = await runCli(tscBin, ["--noEmit", "-p", "tests/e2e/tsconfig.json"]);
      assertEqual(res.exitCode, 0, `tsc failed:\n${res.stdout}\n${res.stderr}`);
      return "TypeScript 6.0.3 strict --noEmit exited 0";
    })
  );

  checks.push(
    await runCheck("python-py_compile", async () => {
      const res = await runCli("python3", [
        "-m",
        "py_compile",
        "tests/e2e/ui_runner.py",
        "tests/e2e/harness/py_helpers.py",
      ]);
      assertEqual(res.exitCode, 0, `py_compile failed:\n${res.stderr}`);
      return "py_compile exited 0 for ui_runner.py and py_helpers.py";
    })
  );

  checks.push(
    await runCheck("port-allocator", async () => {
      const ports = await allocateFreePorts(5, "127.0.0.1");
      assertEqual(new Set(ports).size, 5, "Expected 5 distinct ephemeral ports");
      for (const p of ports) {
        assert(p >= 1024 && p <= 65535, `Invalid port ${p}`);
      }
      return `Allocated unique loopback ports: ${ports.join(", ")}`;
    })
  );

  checks.push(
    await runCheck("tempdb-wal-shm-cleanup", async () => {
      const ctx = createTempDbDir("sa-selftest-db-");
      writeFileSync(ctx.dbPath, "db");
      writeFileSync(`${ctx.dbPath}-wal`, "wal");
      writeFileSync(`${ctx.dbPath}-shm`, "shm");
      assert(existsSync(ctx.dir), "Temp dir should exist before cleanup");
      ctx.cleanup();
      assert(!existsSync(ctx.dir), "Temp dir must be removed after cleanup");
      assert(!existsSync(`${ctx.dbPath}-wal`), "WAL file must be removed");
      assert(!existsSync(`${ctx.dbPath}-shm`), "SHM file must be removed");
      return `Verified temp DB + WAL/SHM creation & cleanup at ${ctx.dir}`;
    })
  );

  checks.push(
    await runCheck("mock-servers-control-lifecycle", async () => {
      const mocks = new MockSuite();
      await mocks.start();
      try {
        // Test CRT /__control switching
        await fetch(`${mocks.controlUrl}/__control/crt`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ subdomains: ["alpha.example.com", "beta.example.com"] }),
        });
        const crtRes = await (await fetch(`${mocks.crt.url}/?q=%.example.com&output=json`)).json();
        assert(Array.isArray(crtRes) && crtRes.length === 2, "MockCrtServer dynamic switch failed");

        await fetch(`${mocks.controlUrl}/__control/crt`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode: "error_503" }),
        });
        const crt503 = await fetch(`${mocks.crt.url}/?q=%.example.com&output=json`);
        assertEqual(crt503.status, 503, "MockCrtServer 503 switch");

        // Test DoH /__control switching
        await fetch(`${mocks.controlUrl}/__control/doh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode: "permissive" }),
        });
        const dohRes = (await (await fetch(`${mocks.doh.url}?name=example.com&type=TXT`)).json()) as {
          Answer?: Array<{ data: string }>;
        };
        assert(dohRes.Answer?.[0]?.data.includes("+all"), "MockDohServer permissive switch failed");

        // Test LLM /__control switching
        await fetch(`${mocks.controlUrl}/__control/llm`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode: "success" }),
        });
        const llmRes = await fetch(mocks.llm.url, {
          method: "POST",
          headers: { Authorization: "Bearer k", "Content-Type": "application/json" },
          body: JSON.stringify({ model: "m", max_tokens: 100, messages: [] }),
        });
        assertEqual(llmRes.status, 200, "MockLlmServer 200");
        assertEqual(mocks.canary.hits, 0, "Canary hits 0");
      } finally {
        await mocks.stop();
      }
      return "MockCrtServer, MockDohServer, MockLlmServer, CanaryServer started, switched, and stopped cleanly";
    })
  );

  checks.push(
    await runCheck("zero-internal-src-imports", async () => {
      const files = collectE2EFiles(join(REPO_ROOT, "tests/e2e"));
      const forbiddenApi = ["apps", "api", "src"].join("/");
      const forbiddenWeb = ["apps", "web", "src"].join("/");
      for (const file of files) {
        const text = readFileSync(file, "utf8");
        assert(
          !text.includes(forbiddenApi) && !text.includes(forbiddenWeb),
          `Opaque-box boundary violation in ${file}`
        );
      }
      return `Verified 0 internal src imports across ${files.length} E2E files`;
    })
  );

  checks.push(
    await runCheck("ts-negative-anti-tautology-assertions", async () => {
      const expectThrows = (fn: () => void, label: string) => {
        let threw = false;
        try {
          fn();
        } catch (err) {
          threw = err instanceof E2EAssertionError;
        }
        assert(threw, `Negative check failed to throw E2EAssertionError: ${label}`);
      };

      expectThrows(() => assertScanReport({ domain: "example.com", riskScore: 105 }), "invalid score");
      expectThrows(() => assertHealthPayload({ status: "bad" }), "invalid health");
      expectThrows(() => assertNoEmDash("texto \u2014 malo", "selftest"), "em dash");
      expectThrows(
        () => assertErrorCode(200, { error: "x", code: "OK" }, [422], ["SSRF_BLOCKED"], "wrong status"),
        "wrong HTTP status"
      );
      expectThrows(() => {
        const base = makeValidScanReportFixture({ riskScore: 45, riskLevel: "medium" });
        base.http.statusCode = null;
        assertScoringConsistency(base);
      }, "inflated statusCode=null score");

      return "5 TypeScript negative anti-tautology assertions properly rejected broken fixtures";
    })
  );

  checks.push(
    await runCheck("playwright-chromium-and-contrast-selftest", async () => {
      const contrastPath = resolveContrastScript();
      assert(existsSync(contrastPath), `contrast-check.py not found at ${contrastPath}`);
      const res = await runCli("python3", ["tests/e2e/harness/py_helpers.py", "--selftest", contrastPath], {
        timeoutMs: 30_000,
      });
      assertEqual(res.exitCode, 0, `py_helpers --selftest failed:\n${res.stdout}\n${res.stderr}`);
      const parsed = JSON.parse(res.stdout) as {
        ok?: boolean;
        browserVersion?: string;
        amberContrast?: string;
        greyContrastRejected?: string;
      };
      assertEqual(parsed.ok, true, "py_helpers selftest ok");
      return `Chromium ${parsed.browserVersion ?? "unknown"} + contrast-check.py (${parsed.amberContrast} PASS / ${parsed.greyContrastRejected} REJECT) + Python negative checks OK`;
    })
  );

  checks.push(
    await runCheck("runner-skip-and-failure-semantics", async () => {
      const skipErr = new E2ESkipError("simulated offline skip");
      assert(!(skipErr instanceof E2EAssertionError), "E2ESkipError must not be an E2EAssertionError");
      const mockCtx = { mocks: new MockSuite() } as unknown as SharedApiSuiteContext;
      const results = await runCases(
        [
          {
            meta: { id: "SELFTEST-PASS", tier: 1, features: ["F17"], surface: "cli", title: "pass" },
            run: async () => "ok-evidence",
          },
          {
            meta: { id: "SELFTEST-SKIP", tier: 1, features: ["F17"], surface: "cli", title: "skip" },
            run: async () => {
              throw new E2ESkipError("OS DNS unavailable for live check");
            },
          },
          {
            meta: { id: "SELFTEST-FAIL", tier: 1, features: ["F17"], surface: "cli", title: "fail" },
            run: async () => {
              throw new E2EAssertionError("expected failure");
            },
          },
        ],
        mockCtx
      );
      assertEqual(results.length, 3, "Expected 3 self-test results");
      assertEqual(results[0].status, "passed", "pass status");
      assertEqual(results[0].evidence, "ok-evidence", "pass evidence");
      assertEqual(results[1].status, "skipped", "skip status");
      assertEqual(results[1].evidence, "OS DNS unavailable for live check", "skip evidence");
      assertEqual(results[1].error, null, "skip error must be null");
      assertEqual(results[2].status, "failed", "fail status");
      assertEqual(results[2].error, "expected failure", "fail error");

      const files = collectE2EFiles(join(REPO_ROOT, "tests/e2e"));
      const legacySkipMarker = ["Air-gapped", "DNS", "skip"].join(" ");
      const legacyHelperName = ["assertScanSuccess", "OrAirgapped"].join("");
      for (const file of files) {
        const text = readFileSync(file, "utf8");
        assert(!text.includes(legacySkipMarker), `Legacy disguised skip string found in ${file}`);
        assert(!text.includes(legacyHelperName), `Removed helper reference found in ${file}`);
      }
      return `runCases() skip/failure semantics verified and 0 legacy skip markers across ${files.length} files`;
    })
  );

  return {
    ok: checks.every((c) => c.ok),
    checks,
  };
}
