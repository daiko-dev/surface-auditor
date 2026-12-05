#!/usr/bin/env bun
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { MockSuite } from "./harness/mocks.ts";
import { detectNetworkCapabilities } from "./harness/network.ts";
import { runSelfTest } from "./harness/self_test.ts";
import {
  REPO_ROOT,
  registerGlobalCleanupHooks,
  runCli,
  spawnApiServer,
  spawnWebServer,
  type ApiServerHandle,
  type WebServerHandle,
} from "./harness/servers.ts";
import {
  ALL_FEATURES,
  type E2ETestMeta,
  type E2ETestResult,
  type FeatureId,
  type TierId,
  type UiRunnerJsonReport,
} from "./harness/types.ts";
import { getTier1ApiCliMetadata, runTier1ApiCliTests } from "./suites/tier1_api_cli.ts";
import { getTier2ApiSecurityMetadata, runTier2ApiSecurityTests } from "./suites/tier2_api_security.ts";
import { getTier3ApiCombosMetadata, runTier3ApiCombosTests } from "./suites/tier3_api_combos.ts";

interface CliOptions {
  help: boolean;
  inventory: boolean;
  selfTest: boolean;
  json: boolean;
  tier: "1" | "2" | "3" | "4" | "all" | null;
}

function parseCliArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    help: false,
    inventory: false,
    selfTest: false,
    json: false,
    tier: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--inventory") {
      opts.inventory = true;
    } else if (arg === "--self-test") {
      opts.selfTest = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--all") {
      opts.tier = "all";
    } else if (arg.startsWith("--tier=")) {
      const val = arg.slice("--tier=".length);
      if (val === "1" || val === "2" || val === "3" || val === "4" || val === "all") {
        opts.tier = val;
      } else {
        throw new Error(`Invalid tier value: ${val}. Expected 1, 2, 3, 4, or all.`);
      }
    } else if (arg === "--tier") {
      const next = argv[i + 1];
      if (next === "1" || next === "2" || next === "3" || next === "4" || next === "all") {
        opts.tier = next;
        i += 1;
      } else {
        throw new Error(`Invalid --tier argument: ${String(next)}. Expected 1, 2, 3, 4, or all.`);
      }
    } else {
      throw new Error(`Unknown CLI flag: ${arg}`);
    }
  }

  return opts;
}

function printHelp(): void {
  console.log(`surface-auditor Opaque-Box E2E Test Runner

Usage:
  bun tests/e2e/run.ts --inventory [--json]
  bun tests/e2e/run.ts --self-test [--json]
  bun tests/e2e/run.ts --tier <1|2|3|4|all> [--json]
  ./tests/e2e/run.sh [--inventory | --self-test | --tier <1|2|3|4|all>]
`);
}

interface UiListJsonOutput {
  tests: Array<{ id: string; tier: "tier1" | "tier2" | "tier3" | "tier4"; features: FeatureId[]; title: string }>;
}

async function fetchUiInventory(): Promise<E2ETestMeta[]> {
  const res = await runCli("python3", ["tests/e2e/ui_runner.py", "--list-json"]);
  if (res.exitCode !== 0) {
    throw new Error(`Failed to read UI inventory from ui_runner.py: ${res.stderr}`);
  }
  const parsed = JSON.parse(res.stdout) as UiListJsonOutput;
  return parsed.tests.map((t) => ({
    id: t.id,
    tier: Number(t.tier.replace("tier", "")) as TierId,
    features: t.features,
    surface: t.tier === "tier3" || t.tier === "tier4" ? "fullstack" : "ui",
    title: t.title,
  }));
}

async function buildInventoryReport() {
  const apiMeta = [
    ...getTier1ApiCliMetadata(),
    ...getTier2ApiSecurityMetadata(),
    ...getTier3ApiCombosMetadata(),
  ];
  const uiMeta = await fetchUiInventory();
  const allMeta = [...apiMeta, ...uiMeta];

  const seen = new Set<string>();
  const duplicateIds: string[] = [];
  for (const m of allMeta) {
    if (seen.has(m.id)) duplicateIds.push(m.id);
    seen.add(m.id);
  }

  const totals = {
    tier1: allMeta.filter((m) => m.tier === 1).length,
    tier2: allMeta.filter((m) => m.tier === 2).length,
    tier3: allMeta.filter((m) => m.tier === 3).length,
    tier4: allMeta.filter((m) => m.tier === 4).length,
    all: allMeta.length,
  };

  const byFeature: Record<
    FeatureId,
    { tier1: number; tier2: number; tier3: number; tier4: number; total: number }
  > = {} as Record<FeatureId, { tier1: number; tier2: number; tier3: number; tier4: number; total: number }>;

  for (const f of ALL_FEATURES) {
    byFeature[f] = { tier1: 0, tier2: 0, tier3: 0, tier4: 0, total: 0 };
  }
  for (const m of allMeta) {
    for (const f of m.features) {
      byFeature[f][`tier${m.tier}`] += 1;
      byFeature[f].total += 1;
    }
  }

  const thresholdViolations: string[] = [];
  if (duplicateIds.length > 0) thresholdViolations.push(`Duplicate IDs: ${duplicateIds.join(", ")}`);
  if (totals.tier1 < 85) thresholdViolations.push(`Tier 1 count ${totals.tier1} < 85`);
  if (totals.tier2 < 85) thresholdViolations.push(`Tier 2 count ${totals.tier2} < 85`);
  if (totals.tier3 < 17) thresholdViolations.push(`Tier 3 count ${totals.tier3} < 17`);
  if (totals.tier4 < 9) thresholdViolations.push(`Tier 4 count ${totals.tier4} < 9`);
  if (totals.all < 196) thresholdViolations.push(`Total count ${totals.all} < 196`);
  for (const f of ALL_FEATURES) {
    if (byFeature[f].tier1 < 5) thresholdViolations.push(`${f} tier1 count ${byFeature[f].tier1} < 5`);
    if (byFeature[f].tier2 < 5) thresholdViolations.push(`${f} tier2 count ${byFeature[f].tier2} < 5`);
  }

  return {
    ok: thresholdViolations.length === 0,
    totals,
    duplicateIds,
    thresholdViolations,
    byFeature,
    tests: allMeta,
  };
}

async function runPythonUiTier(params: {
  tier: "1" | "2" | "3" | "4";
  webUrl: string;
  webNoKeyUrl: string;
  webRateLimitUrl: string;
  apiUrl: string;
  mockControlUrl: string;
  dnsAvailable: boolean;
}): Promise<E2ETestResult[]> {
  const tempOutDir = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "sa-ui-json-"));
  const jsonOut = join(tempOutDir, `ui-tier${params.tier}.json`);
  const contrastScript =
    process.env.CONTRAST_CHECK_SCRIPT?.trim() ||
    join(homedir(), ".gemini/skills/antislop-human/contrast-check.py");

  try {
    const cliArgs = [
      "tests/e2e/ui_runner.py",
      "--tier",
      params.tier,
      "--web-url",
      params.webUrl,
      "--web-nokey-url",
      params.webNoKeyUrl,
      "--web-ratelimit-url",
      params.webRateLimitUrl,
      "--api-url",
      params.apiUrl,
      "--mock-control-url",
      params.mockControlUrl,
      "--contrast-script",
      contrastScript,
      "--repo-root",
      REPO_ROOT,
      "--dns-available",
      params.dnsAvailable ? "true" : "false",
      "--json-out",
      jsonOut,
    ];
    const res = await runCli("python3", cliArgs, {
      env: { PYTHONDONTWRITEBYTECODE: "1" },
      timeoutMs: 240_000,
    });
    let report: UiRunnerJsonReport;
    try {
      report = JSON.parse(readFileSync(jsonOut, "utf8")) as UiRunnerJsonReport;
    } catch (err) {
      throw new Error(
        `ui_runner.py failed to produce JSON report (exit=${res.exitCode}): ${res.stdout}\n${res.stderr}\n${String(err)}`
      );
    }

    if (res.exitCode !== 0 && !report.results.some((r) => r.status === "failed")) {
      throw new Error(
        `ui_runner.py exited ${res.exitCode} without failed results:\n${res.stdout}\n${res.stderr}`
      );
    }

    return report.results.map((r) => {
      if (r.status !== "passed" && r.status !== "failed" && r.status !== "skipped") {
        throw new Error(`Invalid status ${String(r.status)} returned by ui_runner.py for ${r.id}`);
      }
      return {
        id: r.id,
        tier: Number(r.tier.replace("tier", "")) as TierId,
        features: r.features,
        surface: r.tier === "tier3" || r.tier === "tier4" ? "fullstack" : "ui",
        title: r.title,
        status: r.status,
        durationMs: r.durationMs,
        evidence: r.evidence,
        error: r.error ?? null,
      };
    });
  } finally {
    rmSync(tempOutDir, { recursive: true, force: true });
  }
}

async function runTierExecution(tier: "1" | "2" | "3" | "4" | "all", jsonMode: boolean): Promise<number> {
  registerGlobalCleanupHooks();
  const network = await detectNetworkCapabilities();
  if (!jsonMode) {
    console.log(`Preflight network capabilities: ${network.details.join(" | ")}`);
  }

  const mocks = new MockSuite();
  await mocks.start();

  const handlesToStop: Array<{ stop: () => Promise<void> }> = [];
  try {
    const needTier1 = tier === "1" || tier === "all";
    const needTier2 = tier === "2" || tier === "all";
    const needTier3 = tier === "3" || tier === "all";
    const needTier4 = tier === "4" || tier === "all";

    let mainApi: ApiServerHandle | null = null;
    let mainWeb: WebServerHandle | null = null;
    let noKeyApi: ApiServerHandle | null = null;
    let noKeyWeb: WebServerHandle | null = null;
    let rateLimitApi: ApiServerHandle | null = null;
    let rateLimitWeb: WebServerHandle | null = null;

    // Primary MAIN stack (always needed for tiers 1-4)
    mainApi = await spawnApiServer({
      crtApiUrl: mocks.crt.url,
      dohApiUrl: mocks.doh.url,
      llmApiUrl: mocks.llm.url,
      llmApiKey: "e2e-mock-secret-key",
      rateLimitMax: 2000,
      rateLimitWindowMs: 60_000,
    });
    handlesToStop.push(mainApi);

    mainWeb = await spawnWebServer({ apiUrl: mainApi.url });
    handlesToStop.push(mainWeb);

    // Browser UI traffic uses Vite's same-origin /api proxy; CORS tests spawn isolated API servers.
    noKeyApi = await spawnApiServer({
      crtApiUrl: mocks.crt.url,
      dohApiUrl: mocks.doh.url,
      llmApiUrl: mocks.llm.url,
      llmApiKey: "",
      rateLimitMax: 2000,
      rateLimitWindowMs: 60_000,
    });
    handlesToStop.push(noKeyApi);

    if (needTier3 || needTier4) {
      noKeyWeb = await spawnWebServer({ apiUrl: noKeyApi.url });
      handlesToStop.push(noKeyWeb);

      rateLimitApi = await spawnApiServer({
        crtApiUrl: mocks.crt.url,
        dohApiUrl: mocks.doh.url,
        llmApiUrl: mocks.llm.url,
        llmApiKey: "e2e-mock-secret-key",
        rateLimitMax: 2,
        rateLimitWindowMs: 60_000,
      });
      handlesToStop.push(rateLimitApi);

      rateLimitWeb = await spawnWebServer({ apiUrl: rateLimitApi.url });
      handlesToStop.push(rateLimitWeb);
    }

    const sharedCtx = {
      network,
      mocks,
      mainApi,
      mainWeb,
      noKeyApi,
    };

    const allResults: E2ETestResult[] = [];
    const printResult = (r: E2ETestResult) => {
      if (jsonMode) return;
      const tag = r.status === "passed" ? "PASS" : r.status === "skipped" ? "SKIP" : "FAIL";
      const detail = r.status === "failed" ? r.error ?? "failed" : r.evidence ?? "";
      console.log(`[${tag}] ${r.id} (T${r.tier} ${r.features.join(",")}, ${r.durationMs}ms) - ${detail}`);
    };

    if (needTier1) {
      const apiT1 = await runTier1ApiCliTests(sharedCtx);
      apiT1.forEach(printResult);
      allResults.push(...apiT1);

      const uiT1 = await runPythonUiTier({
        tier: "1",
        webUrl: mainWeb.url,
        webNoKeyUrl: noKeyWeb?.url ?? "",
        webRateLimitUrl: rateLimitWeb?.url ?? "",
        apiUrl: mainApi.url,
        mockControlUrl: mocks.controlUrl,
        dnsAvailable: network.dnsAvailable,
      });
      uiT1.forEach(printResult);
      allResults.push(...uiT1);
    }

    if (needTier2) {
      const apiT2 = await runTier2ApiSecurityTests(sharedCtx);
      apiT2.forEach(printResult);
      allResults.push(...apiT2);

      const uiT2 = await runPythonUiTier({
        tier: "2",
        webUrl: mainWeb.url,
        webNoKeyUrl: noKeyWeb?.url ?? "",
        webRateLimitUrl: rateLimitWeb?.url ?? "",
        apiUrl: mainApi.url,
        mockControlUrl: mocks.controlUrl,
        dnsAvailable: network.dnsAvailable,
      });
      uiT2.forEach(printResult);
      allResults.push(...uiT2);
    }

    if (needTier3) {
      const apiT3 = await runTier3ApiCombosTests(sharedCtx);
      apiT3.forEach(printResult);
      allResults.push(...apiT3);

      const uiT3 = await runPythonUiTier({
        tier: "3",
        webUrl: mainWeb.url,
        webNoKeyUrl: noKeyWeb!.url,
        webRateLimitUrl: rateLimitWeb!.url,
        apiUrl: mainApi.url,
        mockControlUrl: mocks.controlUrl,
        dnsAvailable: network.dnsAvailable,
      });
      uiT3.forEach(printResult);
      allResults.push(...uiT3);
    }

    if (needTier4) {
      const uiT4 = await runPythonUiTier({
        tier: "4",
        webUrl: mainWeb.url,
        webNoKeyUrl: noKeyWeb!.url,
        webRateLimitUrl: rateLimitWeb!.url,
        apiUrl: mainApi.url,
        mockControlUrl: mocks.controlUrl,
        dnsAvailable: network.dnsAvailable,
      });
      uiT4.forEach(printResult);
      allResults.push(...uiT4);
    }

    const passed = allResults.filter((r) => r.status === "passed").length;
    const failed = allResults.filter((r) => r.status === "failed").length;
    const skipped = allResults.filter((r) => r.status === "skipped").length;
    const summary = {
      tier,
      total: allResults.length,
      passed,
      failed,
      skipped,
      byTier: {
        tier1: allResults.filter((r) => r.tier === 1).length,
        tier2: allResults.filter((r) => r.tier === 2).length,
        tier3: allResults.filter((r) => r.tier === 3).length,
        tier4: allResults.filter((r) => r.tier === 4).length,
      },
      results: allResults,
    };

    if (jsonMode) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(
        `\nE2E Summary (tier=${tier}): total=${summary.total} passed=${passed} failed=${failed} skipped=${skipped}`
      );
      const tierBreakdown = ([1, 2, 3, 4] as const)
        .map((t) => {
          const sub = allResults.filter((r) => r.tier === t);
          if (sub.length === 0) return null;
          const p = sub.filter((r) => r.status === "passed").length;
          const s = sub.filter((r) => r.status === "skipped").length;
          const f = sub.filter((r) => r.status === "failed").length;
          return `T${t}=${p}/${sub.length}` + (s > 0 ? `(skip=${s})` : "") + (f > 0 ? `(fail=${f})` : "");
        })
        .filter((x): x is string => x !== null);
      if (tierBreakdown.length > 0) {
        console.log(`  By tier: ${tierBreakdown.join(" | ")}`);
      }
      if (skipped > 0) {
        console.log("\nSkipped tests:");
        for (const r of allResults.filter((x) => x.status === "skipped")) {
          console.log(`  - ${r.id}: ${r.evidence ?? "skipped"}`);
        }
      }
      if (failed > 0) {
        console.log("\nFailed tests:");
        for (const r of allResults.filter((x) => x.status === "failed")) {
          console.log(`  - ${r.id}: ${r.error ?? "unknown error"}`);
        }
      }
    }

    return failed === 0 && passed > 0 ? 0 : 1;
  } finally {
    for (const h of handlesToStop.reverse()) {
      try {
        await h.stop();
      } catch {
        // Ignore teardown errors to ensure all handles close.
      }
    }
    await mocks.stop();
  }
}

async function main(): Promise<number> {
  let opts: CliOptions;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  if (opts.inventory) {
    const inv = await buildInventoryReport();
    if (opts.json) {
      console.log(JSON.stringify(inv, null, 2));
    } else {
      console.log("Opaque-Box E2E Test Inventory:");
      console.log(
        `  Tier 1: ${inv.totals.tier1} | Tier 2: ${inv.totals.tier2} | Tier 3: ${inv.totals.tier3} | Tier 4: ${inv.totals.tier4} | Total: ${inv.totals.all}`
      );
      console.log(`  Duplicates: ${inv.duplicateIds.length}`);
      console.log("\nFeature Matrix:");
      for (const f of ALL_FEATURES) {
        const c = inv.byFeature[f];
        console.log(
          `  ${f.padEnd(3)} -> T1: ${String(c.tier1).padStart(2)} | T2: ${String(c.tier2).padStart(2)} | T3: ${String(c.tier3).padStart(2)} | T4: ${String(c.tier4).padStart(2)} | Total: ${String(c.total).padStart(2)}`
        );
      }
      if (!inv.ok) {
        console.error(`\nInventory threshold errors:\n${inv.thresholdViolations.join("\n")}`);
      }
    }
    return inv.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const summary = await runSelfTest();
    if (opts.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      for (const c of summary.checks) {
        console.log(`[${c.ok ? "PASS" : "FAIL"}] ${c.name} (${c.durationMs}ms) - ${c.detail}`);
      }
      console.log(`\nSelf-test status: ${summary.ok ? "PASSED" : "FAILED"}`);
    }
    return summary.ok ? 0 : 1;
  }

  if (opts.tier) {
    return runTierExecution(opts.tier, opts.json);
  }

  printHelp();
  console.error("Error: specify --inventory, --self-test, or --tier <1|2|3|4|all>.");
  return 2;
}

const code = await main();
process.exit(code);
