import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  assert,
  assertDeepEqual,
  assertDiffPayload,
  assertEqual,
  assertErrorCode,
  assertHealthPayload,
  assertHistoryListPayload,
  assertIsoTimestamp,
  assertScanReport,
  EXPECTED_SECURITY_HEADERS,
  makeValidScanReportFixture,
} from "../harness/assertions.ts";
import { REPO_ROOT, runCli, spawnApiServer } from "../harness/servers.ts";
import type { E2ETestMeta, E2ETestResult } from "../harness/types.ts";
import {
  assertScanSuccessOrOfflineDns422,
  assertScanSuccessOrSkip,
  getOrCreateValidScanReport,
  httpJson,
  isAllowedUntrackedDoc,
  postAnalyze,
  postScan,
  requireDns,
  requireHttps,
  runCases,
  type ApiSuiteCase,
  type SharedApiSuiteContext,
} from "./helpers.ts";

const TIER1_CASES: ApiSuiteCase[] = [
  // F1: Monorepo Workspace & Scripts (5)
  {
    meta: { id: "T1-F01-01", tier: 1, features: ["F1"], surface: "cli", title: "Root workspace manifest and synchronized bun.lock" },
    run: async () => {
      const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { workspaces?: string[] };
      assertDeepEqual(pkg.workspaces, ["apps/*"], "Root package.json workspaces");
      assert(existsSync(join(REPO_ROOT, "bun.lock")), "bun.lock must exist");
      const lockText = readFileSync(join(REPO_ROOT, "bun.lock"), "utf8");
      assert(lockText.includes("apps/api") && lockText.includes("apps/web"), "bun.lock must list apps/api and apps/web");
      const dryRun = await runCli("bun", ["install", "--frozen-lockfile", "--dry-run"]);
      assertEqual(dryRun.exitCode, 0, `bun install --frozen-lockfile --dry-run failed: ${dryRun.stderr}`);
      return "bun.lock synchronized; frozen-lockfile dry-run exit 0";
    },
  },
  {
    meta: { id: "T1-F01-02", tier: 1, features: ["F1"], surface: "cli", title: "Root bun run check passes across api and web" },
    run: async () => {
      const res = await runCli("bun", ["run", "check"], { timeoutMs: 90_000 });
      assertEqual(res.exitCode, 0, `bun run check failed:\n${res.stdout}\n${res.stderr}`);
      return `bun run check exited 0 in ${res.durationMs}ms`;
    },
  },
  {
    meta: { id: "T1-F01-03", tier: 1, features: ["F1"], surface: "cli", title: "Root bun run build produces SvelteKit output" },
    run: async () => {
      const res = await runCli("bun", ["run", "build"], { timeoutMs: 90_000 });
      assertEqual(res.exitCode, 0, `bun run build failed:\n${res.stdout}\n${res.stderr}`);
      const outputDir = join(REPO_ROOT, "apps/web/.svelte-kit/output");
      assert(existsSync(outputDir), "apps/web/.svelte-kit/output must exist after build");
      return `bun run build exited 0; output exists at .svelte-kit/output`;
    },
  },
  {
    meta: { id: "T1-F01-04", tier: 1, features: ["F1"], surface: "cli", title: "Root bun run test executes backend suite cleanly" },
    run: async () => {
      const res = await runCli("bun", ["run", "test"], { timeoutMs: 60_000 });
      assertEqual(res.exitCode, 0, `bun run test failed:\n${res.stdout}\n${res.stderr}`);
      assert(/\b0 fail\b/.test(res.stdout + res.stderr) || /\bpass\b/i.test(res.stdout + res.stderr), "Expected passing test summary");
      return `bun run test exited 0 in ${res.durationMs}ms`;
    },
  },
  {
    meta: { id: "T1-F01-05", tier: 1, features: ["F1"], surface: "cli", title: "Workspace package manifests and per-filter check scripts" },
    run: async () => {
      for (const app of ["api", "web"]) {
        const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "apps", app, "package.json"), "utf8")) as Record<string, unknown>;
        assertEqual(pkg.type, "module", `apps/${app} type`);
        assertEqual(pkg.private, true, `apps/${app} private`);
        const check = await runCli("bun", ["--filter", app, "check"], { timeoutMs: 60_000 });
        assertEqual(check.exitCode, 0, `bun --filter ${app} check failed:\n${check.stderr}`);
      }
      return "api and web manifests & checks verified";
    },
  },

  // F2: Tailwind v4 & Vite 8 Setup (5)
  {
    meta: { id: "T1-F02-01", tier: 1, features: ["F2"], surface: "cli", title: "Web scripts avoid --bun and bunx and pass check" },
    run: async () => {
      const raw = readFileSync(join(REPO_ROOT, "apps/web/package.json"), "utf8");
      const pkg = JSON.parse(raw) as { scripts?: Record<string, string> };
      const scriptsStr = JSON.stringify(pkg.scripts ?? {});
      assert(!scriptsStr.includes("--bun") && !scriptsStr.includes("bunx"), "apps/web/package.json must not use --bun or bunx");
      const check = await runCli("bun", ["--filter", "web", "check"], { timeoutMs: 60_000 });
      assertEqual(check.exitCode, 0, `web check failed: ${check.stderr}`);
      return "Zero --bun/bunx in web scripts; web check exit 0";
    },
  },
  {
    meta: { id: "T1-F02-02", tier: 1, features: ["F2"], surface: "docs", title: "Vite config integrates Tailwind v4 and compiled CSS output exists" },
    run: async () => {
      const viteCfg = readFileSync(join(REPO_ROOT, "apps/web/vite.config.ts"), "utf8");
      assert(viteCfg.includes("@tailwindcss/vite"), "vite.config.ts must import @tailwindcss/vite");
      assert(viteCfg.includes("@sveltejs/kit/vite"), "vite.config.ts must import @sveltejs/kit/vite");
      const assetsDir = join(REPO_ROOT, "apps/web/.svelte-kit/output/client/_app/immutable/assets");
      if (!existsSync(assetsDir)) {
        const build = await runCli("bun", ["--filter", "web", "build"], { timeoutMs: 90_000 });
        assertEqual(build.exitCode, 0, `web build failed: ${build.stderr}`);
      }
      const cssFiles = readdirSync(assetsDir).filter((f) => f.endsWith(".css"));
      assert(cssFiles.length >= 1, "Expected compiled CSS assets in _app/immutable/assets");
      const cssContent = readFileSync(join(assetsDir, cssFiles[0]), "utf8");
      assert(cssContent.length > 200, "Compiled CSS asset must be non-empty");
      return `Verified Tailwind v4 plugin & compiled CSS (${cssFiles[0]}, ${cssContent.length} bytes)`;
    },
  },
  {
    meta: { id: "T1-F02-03", tier: 1, features: ["F2"], surface: "cli", title: "Svelte 5 runes mode configured in vite.config.ts without errors" },
    run: async () => {
      const viteCfg = readFileSync(join(REPO_ROOT, "apps/web/vite.config.ts"), "utf8");
      assert(viteCfg.includes("runes"), "vite.config.ts must configure Svelte 5 runes option");
      const check = await runCli("bun", ["--filter", "web", "check"], { timeoutMs: 60_000 });
      assertEqual(check.exitCode, 0, `svelte-check failed:\n${check.stdout}\n${check.stderr}`);
      return "runes option configured and svelte-check exited 0";
    },
  },
  {
    meta: { id: "T1-F02-04", tier: 1, features: ["F2"], surface: "api", title: "Vite dev server serves Spanish HTML document on loopback" },
    run: async (ctx) => {
      const res = await fetch(`${ctx.mainWeb.url}/`);
      assertEqual(res.status, 200, "GET / status");
      const ctype = res.headers.get("content-type") ?? "";
      assert(ctype.includes("text/html"), `Expected text/html, got ${ctype}`);
      const html = await res.text();
      assert(/<html[^>]+lang=["']es["']/i.test(html), "HTML shell must declare lang='es'");
      return `GET ${ctx.mainWeb.url}/ -> 200 text/html with lang='es'`;
    },
  },
  {
    meta: { id: "T1-F02-05", tier: 1, features: ["F2"], surface: "api", title: "Vite dev /api proxy forwards requests to VITE_API_URL" },
    run: async (ctx) => {
      const res = await httpJson(`${ctx.mainWeb.url}/api/health`);
      assertEqual(res.status, 200, "Proxied /api/health status");
      assertHealthPayload(res.json, true);
      return `Proxied GET ${ctx.mainWeb.url}/api/health -> 200`;
    },
  },

  // F3: Strict Zod Schemas (5)
  {
    meta: { id: "T1-F03-01", tier: 1, features: ["F3"], surface: "api", title: "GET /health and GET /api/health satisfy health contract" },
    run: async (ctx) => {
      const h1 = await httpJson(`${ctx.mainApi.url}/health`);
      const h2 = await httpJson(`${ctx.mainApi.url}/api/health`);
      assertEqual(h1.status, 200, "/health status");
      assertEqual(h2.status, 200, "/api/health status");
      assertHealthPayload(h1.json, true);
      assertHealthPayload(h2.json, true);
      return "/health and /api/health validated";
    },
  },
  {
    meta: { id: "T1-F03-02", tier: 1, features: ["F3"], surface: "api", title: "POST /api/scan returns typed ScanReport contract" },
    run: async (ctx) => {
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      ctx.cachedExampleScan = res.json;
      return `POST /api/scan -> 200 id=${res.json.id} score=${res.json.riskScore}`;
    },
  },
  {
    meta: { id: "T1-F03-03", tier: 1, features: ["F3"], surface: "api", title: "POST /api/analyze validates ScanReport and returns markdown + generatedAt" },
    run: async (ctx) => {
      const report = await getOrCreateValidScanReport(ctx);
      const res = await postAnalyze(ctx.mainApi.url, report);
      assertEqual(res.status, 200, `POST /api/analyze failed: ${res.text}`);
      const body = res.json as { markdown?: unknown; generatedAt?: unknown };
      assert(typeof body.markdown === "string" && body.markdown.length > 20, "Expected non-empty markdown");
      assertIsoTimestamp(body.generatedAt, "generatedAt");
      return `POST /api/analyze -> 200 (${body.markdown.length} chars)`;
    },
  },
  {
    meta: { id: "T1-F03-04", tier: 1, features: ["F3"], surface: "api", title: "GET /api/history and ?limit=1 match HistorySummary schema" },
    run: async (ctx) => {
      if (ctx.network.dnsAvailable) {
        const s1 = await postScan(ctx.mainApi.url, "example.com");
        assertEqual(s1.status, 200, "example.com scan");
        const s2 = await postScan(ctx.mainApi.url, "example.org");
        assertEqual(s2.status, 200, "example.org scan");
      }
      const allRes = await httpJson(`${ctx.mainApi.url}/api/history`);
      assertEqual(allRes.status, 200, "GET /api/history");
      const scans = assertHistoryListPayload(allRes.json);
      if (scans.length === 0) {
        requireDns(ctx, "T1-F03-04 history item validation");
      }
      const limRes = await httpJson(`${ctx.mainApi.url}/api/history?limit=1`);
      assertEqual(limRes.status, 200, "GET /api/history?limit=1");
      const limScans = assertHistoryListPayload(limRes.json);
      assert(scans.length >= 1, "Expected >= 1 scan in history");
      assertEqual(limScans.length, 1, "limit=1 must return 1 item");
      return `History schema validated (${scans.length} scans)`;
    },
  },
  {
    meta: { id: "T1-F03-05", tier: 1, features: ["F3"], surface: "api", title: "GET /api/history/:id and /api/history/diff match schemas" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F03-05 history/:id and /diff schemas");
      ctx.mocks.crt.setState({ subdomains: ["api.example.com"] });
      const s1 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s1.status, 200, "Scan 1");
      assertScanReport(s1.json, { requireId: true });
      ctx.mocks.crt.setState({ subdomains: ["www.example.com"] });
      const s2 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s2.status, 200, "Scan 2");
      assertScanReport(s2.json, { requireId: true });

      const byId = await httpJson(`${ctx.mainApi.url}/api/history/${s1.json.id}`);
      assertEqual(byId.status, 200, "GET /api/history/:id");
      assertScanReport(byId.json, { requireId: true });
      assertEqual(byId.json.id, s1.json.id, "Fetched ID");

      const diffRes = await httpJson(
        `${ctx.mainApi.url}/api/history/diff?fromId=${s1.json.id}&toId=${s2.json.id}`
      );
      assertEqual(diffRes.status, 200, `GET /api/history/diff failed: ${diffRes.text}`);
      const diff = assertDiffPayload(diffRes.json);
      assertEqual(diff.domain, "example.com", "Diff domain");
      return `Validated /api/history/${s1.json.id} and /diff`;
    },
  },

  // F4: Hardened SSRF Guard (6: 100% pure HTTP opaque-box)
  {
    meta: { id: "T1-F04-01", tier: 1, features: ["F4"], surface: "api", title: "Public domain passes SSRF guard and resolves public A records" },
    run: async (ctx) => {
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assert(res.json.dns.a.length > 0, "Expected public IPv4 A records for example.com");
      return `example.com resolved A=${res.json.dns.a.join(",")}`;
    },
  },
  {
    meta: { id: "T1-F04-02", tier: 1, features: ["F4"], surface: "api", title: "RFC-valid loopback DNS aliases (localtest.me, sslip.io IPv4/IPv6) blocked 422" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F04-02 loopback DNS alias resolution");
      const aliases = ["localtest.me", "127-0-0-1.sslip.io", "0-0-0-0-0-0-0-1.sslip.io"];
      for (const domain of aliases) {
        const res = await postScan(ctx.mainApi.url, domain);
        assertErrorCode(res.status, res.json, [422], ["SSRF_BLOCKED"], `SSRF DNS alias ${domain}`);
      }
      assertEqual(ctx.mocks.canary.hits, 0, "Canary hits must be 0");
      return `Blocked ${aliases.join(", ")} with 422 SSRF_BLOCKED (0 canary hits)`;
    },
  },
  {
    meta: { id: "T1-F04-03", tier: 1, features: ["F4"], surface: "api", title: "Internal metadata and .local hostnames blocked with 422 SSRF_BLOCKED" },
    run: async (ctx) => {
      for (const domain of ["metadata.google.internal", "internal.local"]) {
        const res = await postScan(ctx.mainApi.url, domain);
        assertErrorCode(res.status, res.json, [422], ["SSRF_BLOCKED"], `Internal hostname ${domain}`);
      }
      assertEqual(ctx.mocks.canary.hits, 0, "Canary hits must be 0");
      return "Blocked metadata.google.internal & internal.local with 422 SSRF_BLOCKED";
    },
  },
  {
    meta: { id: "T1-F04-04", tier: 1, features: ["F4"], surface: "api", title: "Private and link-local IPv4 literals rejected via HTTP (0 canary hits)" },
    run: async (ctx) => {
      for (const target of ["10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254"]) {
        const res = await postScan(ctx.mainApi.url, target);
        assertErrorCode(
          res.status,
          res.json,
          [400, 422],
          ["VALIDATION_ERROR", "SSRF_BLOCKED"],
          `Private IPv4 ${target}`
        );
      }
      assertEqual(ctx.mocks.canary.hits, 0, "Canary hits must be 0");
      return "Rejected 4 private/link-local IPv4 targets via HTTP";
    },
  },
  {
    meta: { id: "T1-F04-05", tier: 1, features: ["F4"], surface: "api", title: "IPv6 loopback, ULA, link-local, and mapped literals rejected via HTTP" },
    run: async (ctx) => {
      for (const target of ["::1", "[::1]", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]"]) {
        const res = await postScan(ctx.mainApi.url, target);
        assertErrorCode(
          res.status,
          res.json,
          [400, 422],
          ["VALIDATION_ERROR", "SSRF_BLOCKED"],
          `IPv6 literal ${target}`
        );
      }
      assertEqual(ctx.mocks.canary.hits, 0, "Canary hits must be 0");
      if (ctx.network.dnsAvailable) {
        const pub = await postScan(ctx.mainApi.url, "example.org");
        assertEqual(pub.status, 200, "Public example.org must succeed");
      }
      return "Rejected 6 IPv6 private/loopback forms via HTTP";
    },
  },
  {
    meta: { id: "T1-F04-06", tier: 1, features: ["F4"], surface: "api", title: "URL/port SSRF targets rejected while public redirect target completes" },
    run: async (ctx) => {
      for (const target of [
        `http://127.0.0.1:${ctx.mocks.canary.port}/`,
        "https://169.254.169.254/latest/meta-data",
        "http://localhost:3001/health",
      ]) {
        const res = await postScan(ctx.mainApi.url, target);
        assertErrorCode(
          res.status,
          res.json,
          [400, 422],
          ["VALIDATION_ERROR", "SSRF_BLOCKED"],
          `URL SSRF ${target}`
        );
      }
      assertEqual(ctx.mocks.canary.hits, 0, "Canary hits must be 0");
      const pub = await postScan(ctx.mainApi.url, "iana.org");
      assertScanSuccessOrOfflineDns422(ctx, pub, "iana.org");
      return "Blocked URL-form SSRF & allowed public iana.org redirect";
    },
  },

  // F5: Passive CT Scanner (5)
  {
    meta: { id: "T1-F05-01", tier: 1, features: ["F5"], surface: "api", title: "Mock CRT_API_URL enumerates subdomains accurately" },
    run: async (ctx) => {
      ctx.mocks.crt.setState({
        subdomains: ["api.example.com", "www.example.com", "mail.example.com"],
      });
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertDeepEqual(
        res.json.crt.subdomains,
        ["api.example.com", "mail.example.com", "www.example.com"],
        "CT subdomains"
      );
      assertEqual(res.json.crt.total, 3, "CT total");
      return "CT enumerated and sorted 3 subdomains";
    },
  },
  {
    meta: { id: "T1-F05-02", tier: 1, features: ["F5"], surface: "api", title: "CT scanner strips wildcard prefixes cleanly" },
    run: async (ctx) => {
      ctx.mocks.crt.setState({
        subdomains: ["*.api.example.com", "*.example.com"],
      });
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      for (const s of res.json.crt.subdomains) {
        assert(!s.includes("*"), `Wildcard leaked: ${s}`);
      }
      assert(res.json.crt.subdomains.includes("api.example.com"), "Expected stripped api.example.com");
      assert(res.json.crt.subdomains.includes("example.com"), "Expected stripped example.com");
      return `Wildcards stripped -> ${JSON.stringify(res.json.crt.subdomains)}`;
    },
  },
  {
    meta: { id: "T1-F05-03", tier: 1, features: ["F5"], surface: "api", title: "CT scanner splits multiline name_value and deduplicates" },
    run: async (ctx) => {
      ctx.mocks.crt.setState({
        entries: [
          { name_value: "www.example.com\napi.example.com", id: 1 },
          { name_value: "www.example.com", id: 2 },
        ],
      });
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertDeepEqual(res.json.crt.subdomains, ["api.example.com", "www.example.com"], "Deduplicated multiline CT");
      assertEqual(res.json.crt.total, 2, "CT total");
      return "Split multiline name_value and deduplicated";
    },
  },
  {
    meta: { id: "T1-F05-04", tier: 1, features: ["F5"], surface: "api", title: "CT scanner lowercases and lexicographically sorts results" },
    run: async (ctx) => {
      ctx.mocks.crt.setState({
        subdomains: ["ZEBRA.example.com", "Alpha.example.com", "beta.example.com"],
      });
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertDeepEqual(
        res.json.crt.subdomains,
        ["alpha.example.com", "beta.example.com", "zebra.example.com"],
        "Sorted lowercase CT"
      );
      return "Lowercased and sorted CT entries";
    },
  },
  {
    meta: { id: "T1-F05-05", tier: 1, features: ["F5"], surface: "api", title: "CT scanner handles empty 200 [] without emitting errors" },
    run: async (ctx) => {
      ctx.mocks.crt.setState({ mode: "empty" });
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertDeepEqual(res.json.crt.subdomains, [], "Empty CT subdomains");
      assertEqual(res.json.crt.total, 0, "Empty CT total");
      const ctWarnings = res.json.warnings.filter((w) => /crt|cert/i.test(w));
      assertEqual(ctWarnings.length, 0, `Unexpected CT warning on 200 []: ${JSON.stringify(ctWarnings)}`);
      return "Empty CT 200 [] returned cleanly with 0 CT warnings";
    },
  },

  // F6: DNS & Email Audit (6)
  {
    meta: { id: "T1-F06-01", tier: 1, features: ["F6"], surface: "api", title: "DNS scanner populates A, AAAA, MX, NS, and TXT records" },
    run: async (ctx) => {
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assert(res.json.dns.a.length > 0, "Expected non-empty dns.a");
      assert(res.json.dns.ns.length > 0, "Expected non-empty dns.ns");
      assert(res.json.dns.txt.length > 0, "Expected non-empty dns.txt");
      assert(Array.isArray(res.json.dns.mx), "Expected dns.mx array");
      return `DNS records: A=${res.json.dns.a.length} AAAA=${res.json.dns.aaaa.length} NS=${res.json.dns.ns.length}`;
    },
  },
  {
    meta: { id: "T1-F06-02", tier: 1, features: ["F6"], surface: "api", title: "DNS scanner parses strict SPF and reject DMARC on example.com" },
    run: async (ctx) => {
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertEqual(res.json.dns.spf.present, true, "example.com SPF present");
      assertEqual(res.json.dns.spf.policy, "strict", "example.com SPF policy");
      assert(res.json.dns.spf.detail.length > 0, "SPF detail non-empty");
      assertEqual(res.json.dns.dmarc.present, true, "example.com DMARC present");
      assertEqual(res.json.dns.dmarc.policy, "reject", "example.com DMARC policy");
      assert(res.json.dns.dmarc.detail.length > 0, "DMARC detail non-empty");
      return "SPF strict & DMARC reject verified";
    },
  },
  {
    meta: { id: "T1-F06-03", tier: 1, features: ["F6"], surface: "api", title: "DOH_API_URL fallback recovers strict SPF on large-TXT domain" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F06-03 DoH strict SPF fallback");
      ctx.mocks.doh.setState({ mode: "strict", resetCalls: true });
      const res = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertEqual(res.status, 200, `cloudflare.com scan failed: ${res.text}`);
      assertScanReport(res.json, { requireId: true });
      assert(ctx.mocks.doh.calls.length > 0, "Expected DOH_API_URL fallback to be called");
      assertEqual(res.json.dns.spf.present, true, "DoH SPF present");
      assertEqual(res.json.dns.spf.policy, "strict", "DoH SPF policy");
      return `DoH fallback succeeded (${ctx.mocks.doh.calls.length} DoH requests)`;
    },
  },
  {
    meta: { id: "T1-F06-04", tier: 1, features: ["F6"], surface: "api", title: "DNS audit classifies softfail SPF and p=none DMARC on iana.org" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F06-04 softfail SPF and p=none DMARC");
      ctx.mocks.doh.setState({ mode: "softfail", dmarcRecord: '"v=DMARC1; p=none;"' });
      const res = await postScan(ctx.mainApi.url, "iana.org");
      assertEqual(res.status, 200, `iana.org scan failed: ${res.text}`);
      assertScanReport(res.json, { requireId: true });
      assertEqual(res.json.dns.dmarc.present, true, "iana.org DMARC present");
      assertEqual(res.json.dns.dmarc.policy, "none", "iana.org DMARC policy");
      assert(
        ["softfail", "strict", "missing"].includes(res.json.dns.spf.policy),
        `Unexpected iana.org SPF policy ${res.json.dns.spf.policy}`
      );
      return `iana.org DMARC=none, SPF=${res.json.dns.spf.policy}`;
    },
  },
  {
    meta: { id: "T1-F06-05", tier: 1, features: ["F6"], surface: "api", title: "DNS audit parses uppercase and split-quote TXT SPF record via DoH" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F06-05 split-quote uppercase SPF via DoH");
      ctx.mocks.doh.setState({ mode: "split_case", resetCalls: true });
      const res = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertEqual(res.status, 200, `cloudflare.com scan failed: ${res.text}`);
      assertScanReport(res.json, { requireId: true });
      assertEqual(res.json.dns.spf.present, true, "Split uppercase SPF present");
      assertEqual(res.json.dns.spf.policy, "strict", "Split uppercase SPF policy");
      return "Parsed uppercase multi-string SPF record as strict";
    },
  },
  {
    meta: { id: "T1-F06-06", tier: 1, features: ["F6"], surface: "api", title: "DNS audit reports missing SPF and DMARC on www.example.com" },
    run: async (ctx) => {
      const res = await postScan(ctx.mainApi.url, "www.example.com");
      assertScanSuccessOrSkip(ctx, res, "www.example.com");
      assertEqual(res.json.dns.spf.present, false, "www.example.com SPF present");
      assertEqual(res.json.dns.spf.record, null, "www.example.com SPF record");
      assertEqual(res.json.dns.spf.policy, "missing", "www.example.com SPF policy");
      assertEqual(res.json.dns.dmarc.present, false, "www.example.com DMARC present");
      assertEqual(res.json.dns.dmarc.record, null, "www.example.com DMARC record");
      assertEqual(res.json.dns.dmarc.policy, "missing", "www.example.com DMARC policy");
      return "Verified missing SPF & DMARC classification";
    },
  },

  // F7: HTTP Redirect & Rebinding-Safe Scanner (5: 100% pure HTTP opaque-box)
  {
    meta: { id: "T1-F07-01", tier: 1, features: ["F7"], surface: "api", title: "HTTP scanner inspects 6 security headers including Referrer-Policy" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F07-01 HTTP 6-header inspection");
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assert(res.json.http.url.startsWith("https://example.com"), `Unexpected url ${res.json.http.url}`);
      const names = res.json.http.headers.map((h) => h.name.toLowerCase());
      for (const expected of EXPECTED_SECURITY_HEADERS) {
        assert(names.includes(expected), `Missing header audit entry for ${expected}`);
      }
      assertEqual(res.json.http.statusCode, 200, "example.com HTTP status");
      return `HTTP status=${String(res.json.http.statusCode)}, 6 headers verified`;
    },
  },
  {
    meta: { id: "T1-F07-02", tier: 1, features: ["F7"], surface: "api", title: "HTTP scanner follows public 301 redirect chain on iana.org" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F07-02 iana.org HTTP redirect chain");
      ctx.mocks.doh.setState({ mode: "strict" });
      const res = await postScan(ctx.mainApi.url, "iana.org");
      assertScanSuccessOrSkip(ctx, res, "iana.org");
      assertEqual(res.json.http.statusCode, 200, "iana.org post-redirect statusCode");
      assert(res.json.http.missingCount <= 2, `Expected iana.org to have most security headers, missingCount=${res.json.http.missingCount}`);
      return `iana.org redirect resolved status=${String(res.json.http.statusCode)} missingCount=${res.json.http.missingCount}`;
    },
  },
  {
    meta: { id: "T1-F07-03", tier: 1, features: ["F7"], surface: "api", title: "HTTP scanner captures exposed Server header and null X-Powered-By" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F07-03 exposedStack header capture");
      const res = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, res, "example.com");
      assertEqual(res.json.http.statusCode, 200, "example.com HTTP status");
      assert(
        typeof res.json.http.exposedStack.server === "string" &&
          res.json.http.exposedStack.server.length > 0,
        `Expected non-null server header on example.com, got ${String(res.json.http.exposedStack.server)}`
      );
      assertEqual(res.json.http.exposedStack.poweredBy, null, "example.com poweredBy");
      return `exposedStack=${JSON.stringify(res.json.http.exposedStack)}`;
    },
  },
  {
    meta: { id: "T1-F07-04", tier: 1, features: ["F7"], surface: "api", title: "HTTP scanner returns normalized 6-header structure across domains" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F07-04 normalized 6-header structure");
      const r1 = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, r1, "example.com");
      const r2 = await postScan(ctx.mainApi.url, "iana.org");
      assertScanSuccessOrSkip(ctx, r2, "iana.org");
      for (const report of [r1.json, r2.json]) {
        assertEqual(report.http.statusCode, 200, `${report.domain} HTTP status`);
        assertEqual(report.http.headers.length, 6, "Must return 6 security headers");
        const set = new Set(report.http.headers.map((h) => h.name.toLowerCase()));
        assertDeepEqual(
          Array.from(set).sort(),
          [...EXPECTED_SECURITY_HEADERS].sort(),
          "Normalized 6 header names"
        );
      }
      return "Normalized 6 OWASP headers verified across multiple domains";
    },
  },
  {
    meta: { id: "T1-F07-05", tier: 1, features: ["F7"], surface: "api", title: "HTTP scanner audits mozilla.org large CSP and Referrer-Policy" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F07-05 mozilla.org large CSP and Referrer-Policy");
      const res = await postScan(ctx.mainApi.url, "mozilla.org");
      assertScanSuccessOrSkip(ctx, res, "mozilla.org");
      assertEqual(res.json.http.statusCode, 200, "mozilla.org HTTP status");
      assertEqual(res.json.http.headers.length, 6, "mozilla.org header count");
      const ref = res.json.http.headers.find((h) => h.name.toLowerCase() === "referrer-policy");
      const csp = res.json.http.headers.find((h) => h.name.toLowerCase() === "content-security-policy");
      assert(ref?.present === true && typeof ref.value === "string" && ref.value.length > 0, "mozilla.org referrer-policy expected present");
      assert(csp?.present === true && typeof csp.value === "string" && csp.value.length >= 500, "mozilla.org CSP >= 500 bytes expected");
      return `mozilla.org status=${String(res.json.http.statusCode)} cspLen=${csp.value.length} missingCount=${res.json.http.missingCount}`;
    },
  },

  // F8: Deterministic Risk Scoring (6: 100% pure HTTP opaque-box)
  {
    meta: { id: "T1-F08-01", tier: 1, features: ["F8"], surface: "api", title: "Well-hardened domain scores strictly lower than unhardened domain" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F08-01 hardened vs unhardened scoring");
      ctx.mocks.doh.setState({ mode: "strict" });
      const iana = await postScan(ctx.mainApi.url, "iana.org");
      assertScanSuccessOrSkip(ctx, iana, "iana.org");
      const www = await postScan(ctx.mainApi.url, "www.example.com");
      assertScanSuccessOrSkip(ctx, www, "www.example.com");
      assertEqual(iana.json.http.statusCode, 200, "iana.org HTTP status");
      assertEqual(www.json.http.statusCode, 200, "www.example.com HTTP status");
      assert(
        iana.json.riskScore < www.json.riskScore,
        `Expected iana.org (${iana.json.riskScore}) < www.example.com (${www.json.riskScore})`
      );
      return `iana.org=${iana.json.riskScore} (${iana.json.riskLevel}) < www.example.com=${www.json.riskScore} (${www.json.riskLevel})`;
    },
  },
  {
    meta: { id: "T1-F08-02", tier: 1, features: ["F8"], surface: "api", title: "Missing SPF/DMARC plus missing HTTP headers yields high/critical score" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F08-02 missing SPF/DMARC and headers scoring");
      const res = await postScan(ctx.mainApi.url, "www.example.com");
      assertScanSuccessOrSkip(ctx, res, "www.example.com");
      assertEqual(res.json.http.statusCode, 200, "www.example.com HTTP status");
      assert(res.json.riskScore >= 70, `Expected high/critical riskScore >= 70, got ${res.json.riskScore}`);
      assert(
        res.json.riskLevel === "high" || res.json.riskLevel === "critical",
        `Expected high/critical riskLevel, got ${res.json.riskLevel}`
      );
      return `www.example.com score=${res.json.riskScore} (${res.json.riskLevel})`;
    },
  },
  {
    meta: { id: "T1-F08-03", tier: 1, features: ["F8"], surface: "api", title: "Email bucket isolation via DoH SPF strict vs permissive (+all)" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F08-03 email SPF strict vs permissive");
      ctx.mocks.doh.setState({ mode: "strict" });
      const strictRes = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertEqual(strictRes.status, 200, "strict cloudflare.com");
      assertScanReport(strictRes.json, { requireId: true });

      ctx.mocks.doh.setState({ mode: "permissive" });
      const permRes = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertEqual(permRes.status, 200, "permissive cloudflare.com");
      assertScanReport(permRes.json, { requireId: true });

      const delta = permRes.json.riskScore - strictRes.json.riskScore;
      assert(delta > 0 && delta <= 40, `Expected permissive SPF delta in (0, 40], got ${delta}`);
      return `Email SPF delta strict(${strictRes.json.riskScore}) -> permissive(${permRes.json.riskScore}) = +${delta}`;
    },
  },
  {
    meta: { id: "T1-F08-04", tier: 1, features: ["F8"], surface: "api", title: "HTTP header penalty isolates risk delta across missingCount=0 vs 6 (cloudflare.com vs example.com)" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F08-04 HTTP header penalty isolation");
      ctx.mocks.doh.setState({ mode: "strict" });
      const cf = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertScanSuccessOrSkip(ctx, cf, "cloudflare.com");
      const ex = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, ex, "example.com");
      assertEqual(cf.json.http.statusCode, 200, "cloudflare.com HTTP status");
      assertEqual(ex.json.http.statusCode, 200, "example.com HTTP status");
      assertEqual(cf.json.http.missingCount, 0, "cloudflare.com missingCount");
      assertEqual(ex.json.http.missingCount, 6, "example.com missingCount");
      const delta = ex.json.riskScore - cf.json.riskScore;
      assert(delta > 0 && delta <= 45, `Expected HTTP header risk delta in (0, 45], got ${delta}`);
      return `cloudflare(0 missing)=${cf.json.riskScore} vs example(6 missing)=${ex.json.riskScore} (delta=+${delta})`;
    },
  },
  {
    meta: { id: "T1-F08-05", tier: 1, features: ["F8"], surface: "api", title: "Exposed stack (Server / X-Powered-By) contributes bounded risk <= 15 on hardened target" },
    run: async (ctx) => {
      requireHttps(ctx, "T1-F08-05 exposed stack scoring");
      ctx.mocks.doh.setState({ mode: "strict" });
      const cf = await postScan(ctx.mainApi.url, "cloudflare.com");
      assertScanSuccessOrSkip(ctx, cf, "cloudflare.com");
      assertEqual(cf.json.http.statusCode, 200, "cloudflare.com HTTP status");
      assertEqual(cf.json.http.missingCount, 0, "cloudflare.com missingCount");
      assert(
        typeof cf.json.http.exposedStack.server === "string" && cf.json.http.exposedStack.server.length > 0,
        `Expected exposed Server header on cloudflare.com, got ${String(cf.json.http.exposedStack.server)}`
      );
      assert(cf.json.riskScore > 0 && cf.json.riskScore <= 15, `Expected Server-only riskScore in (0, 15], got ${cf.json.riskScore}`);
      assertEqual(cf.json.riskLevel, "low", "cloudflare.com riskLevel");

      const node = await postScan(ctx.mainApi.url, "nodejs.org");
      assertScanSuccessOrSkip(ctx, node, "nodejs.org");
      assertEqual(node.json.http.statusCode, 200, "nodejs.org HTTP status");
      assert(
        node.json.http.exposedStack.server !== null && node.json.http.exposedStack.poweredBy !== null,
        `Expected Server and X-Powered-By on nodejs.org, got ${JSON.stringify(node.json.http.exposedStack)}`
      );
      assert(
        node.json.riskScore > cf.json.riskScore,
        `Expected nodejs.org (${node.json.riskScore}) > cloudflare.com (${cf.json.riskScore})`
      );
      return `cloudflare=${cf.json.riskScore} (Server=${cf.json.http.exposedStack.server}) < nodejs=${node.json.riskScore} (poweredBy=${node.json.http.exposedStack.poweredBy})`;
    },
  },
  {
    meta: { id: "T1-F08-06", tier: 1, features: ["F8"], surface: "api", title: "Consecutive scans on same target yield deterministic identical riskScore" },
    run: async (ctx) => {
      const a = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, a, "example.com");
      const b = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, b, "example.com");
      assertEqual(a.json.riskScore, b.json.riskScore, "Deterministic riskScore");
      assertEqual(a.json.riskLevel, b.json.riskLevel, "Deterministic riskLevel");
      return `Repeated scan score=${a.json.riskScore} (${a.json.riskLevel}) deterministic`;
    },
  },

  // F9: SQLite History & Multi-Date Diff (6: 100% pure HTTP opaque-box)
  {
    meta: { id: "T1-F09-01", tier: 1, features: ["F9"], surface: "api", title: "Scan persists to SQLite and retrieves identically via /api/history/:id" },
    run: async (ctx) => {
      const s = await postScan(ctx.mainApi.url, "example.com");
      assertScanSuccessOrSkip(ctx, s, "example.com");
      const fetched = await httpJson(`${ctx.mainApi.url}/api/history/${s.json.id}`);
      assertEqual(fetched.status, 200, "GET /api/history/:id");
      assertScanReport(fetched.json, { requireId: true });
      assertEqual(fetched.json.domain, s.json.domain, "Persisted domain");
      assertEqual(fetched.json.scannedAt, s.json.scannedAt, "Persisted scannedAt");
      assertEqual(fetched.json.riskScore, s.json.riskScore, "Persisted riskScore");
      return `Persisted and retrieved scan id=${s.json.id}`;
    },
  },
  {
    meta: { id: "T1-F09-02", tier: 1, features: ["F9"], surface: "api", title: "History returns scans newest-first and honors limit parameter" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F09-02 history ordering");
      const s1 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s1.status, 200, "Scan 1");
      const s2 = await postScan(ctx.mainApi.url, "example.org");
      assertEqual(s2.status, 200, "Scan 2");
      const list = await httpJson(`${ctx.mainApi.url}/api/history?limit=15`);
      assertEqual(list.status, 200, "History list");
      const scans = assertHistoryListPayload(list.json);
      assert(scans.length >= 2, "Expected >= 2 scans in history");
      assert(scans[0].id > scans[1].id, "Expected newest-first ordering");
      assertEqual(scans[0].domain, "example.org", "Newest scan should be example.org");
      const lim = await httpJson(`${ctx.mainApi.url}/api/history?limit=1`);
      const limScans = assertHistoryListPayload(lim.json);
      assertEqual(limScans.length, 1, "limit=1 length");
      assertEqual(limScans[0].id, scans[0].id, "limit=1 returns newest");
      return `Verified newest-first ordering (top id=${scans[0].id}) & limit=1`;
    },
  },
  {
    meta: { id: "T1-F09-03", tier: 1, features: ["F9"], surface: "api", title: "Mutated MockCrtServer populates inline report.diff and /api/history/diff" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F09-03 inline and endpoint diff");
      ctx.mocks.crt.setState({ subdomains: ["api.example.com", "www.example.com"] });
      const r1 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(r1.status, 200, "Scan 1");
      assertScanReport(r1.json, { requireId: true });

      ctx.mocks.crt.setState({ subdomains: ["admin.example.com", "www.example.com"] });
      const r2 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(r2.status, 200, "Scan 2");
      assertScanReport(r2.json, { requireId: true });

      assert(r2.json.diff !== null && r2.json.diff !== undefined, "Scan 2 must contain inline diff");
      assertDeepEqual(r2.json.diff.added, ["admin.example.com"], "Inline diff.added");
      assertDeepEqual(r2.json.diff.removed, ["api.example.com"], "Inline diff.removed");

      const d = await httpJson(`${ctx.mainApi.url}/api/history/diff?fromId=${r1.json.id}&toId=${r2.json.id}`);
      assertEqual(d.status, 200, "GET /api/history/diff");
      const parsed = assertDiffPayload(d.json);
      assertDeepEqual(parsed.added, ["admin.example.com"], "Endpoint diff.added");
      assertDeepEqual(parsed.removed, ["api.example.com"], "Endpoint diff.removed");
      return "Inline diff and /api/history/diff both match added/removed";
    },
  },
  {
    meta: { id: "T1-F09-04", tier: 1, features: ["F9"], surface: "api", title: "File-backed SQLite database persists across API server restart" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F09-04 file-backed SQLite restart persistence");
      const { createTempDbDir } = await import("../harness/tempdb.ts");
      const tmp = createTempDbDir("sa-restart-");
      try {
        const apiA = await spawnApiServer({
          dbPath: tmp.dbPath,
          crtApiUrl: ctx.mocks.crt.url,
          dohApiUrl: ctx.mocks.doh.url,
          llmApiKey: "restart-key",
        });
        let idA = 0;
        try {
          ctx.mocks.crt.setState({ subdomains: ["persisted.example.com"] });
          const scan = await postScan(apiA.url, "example.com");
          assertEqual(scan.status, 200, "Scan on apiA");
          assertScanReport(scan.json, { requireId: true });
          idA = scan.json.id!;
        } finally {
          await apiA.stop();
        }

        const apiB = await spawnApiServer({
          dbPath: tmp.dbPath,
          crtApiUrl: ctx.mocks.crt.url,
          dohApiUrl: ctx.mocks.doh.url,
          llmApiKey: "restart-key",
        });
        try {
          const hist = await httpJson(`${apiB.url}/api/history`);
          assertEqual(hist.status, 200, "History after restart");
          const scans = assertHistoryListPayload(hist.json);
          assert(scans.some((x) => x.id === idA), `Expected id=${idA} after restart`);
          const single = await httpJson(`${apiB.url}/api/history/${idA}`);
          assertEqual(single.status, 200, "History/:id after restart");
          assertScanReport(single.json, { requireId: true });
          assertDeepEqual(single.json.crt.subdomains, ["persisted.example.com"], "Persisted CT subdomains");
        } finally {
          await apiB.stop();
        }
      } finally {
        tmp.cleanup();
      }
      return "SQLite data survived full API server restart";
    },
  },
  {
    meta: { id: "T1-F09-05", tier: 1, features: ["F9"], surface: "api", title: "DB_PATH=:memory: boots clean and stores ephemeral scans" },
    run: async (ctx) => {
      const memApi = await spawnApiServer({
        dbPath: ":memory:",
        crtApiUrl: ctx.mocks.crt.url,
        dohApiUrl: ctx.mocks.doh.url,
        llmApiKey: "mem-key",
      });
      try {
        const initHist = await httpJson(`${memApi.url}/api/history`);
        assertEqual(initHist.status, 200, "Initial :memory: history");
        assertEqual(assertHistoryListPayload(initHist.json).length, 0, "Expected 0 initial scans");
        requireDns(ctx, "T1-F09-05 :memory: ephemeral scan storage");
        const scan = await postScan(memApi.url, "example.com");
        assertEqual(scan.status, 200, "Scan in :memory: DB");
        const after = await httpJson(`${memApi.url}/api/history`);
        assertEqual(assertHistoryListPayload(after.json).length, 1, "Expected 1 scan in :memory: DB");
      } finally {
        await memApi.stop();
      }
      return "DB_PATH=:memory: isolated and functional";
    },
  },
  {
    meta: { id: "T1-F09-06", tier: 1, features: ["F9"], surface: "api", title: "Multi-scan history diff compares arbitrary older vs newer scan IDs" },
    run: async (ctx) => {
      requireDns(ctx, "T1-F09-06 multi-scan history diff");
      ctx.mocks.crt.setState({ subdomains: ["a.example.com", "b.example.com"] });
      const s1 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s1.status, 200, "Scan 1");
      assertScanReport(s1.json, { requireId: true });

      ctx.mocks.crt.setState({ subdomains: ["a.example.com", "c.example.com"] });
      const s2 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s2.status, 200, "Scan 2");
      assertScanReport(s2.json, { requireId: true });

      ctx.mocks.crt.setState({ subdomains: ["a.example.com", "c.example.com", "d.example.com"] });
      const s3 = await postScan(ctx.mainApi.url, "example.com");
      assertEqual(s3.status, 200, "Scan 3");
      assertScanReport(s3.json, { requireId: true });

      const diff13 = await httpJson(
        `${ctx.mainApi.url}/api/history/diff?fromId=${s1.json.id}&toId=${s3.json.id}`
      );
      assertEqual(diff13.status, 200, "Diff 1->3");
      const parsed = assertDiffPayload(diff13.json);
      assertDeepEqual(parsed.added, ["c.example.com", "d.example.com"], "Diff 1->3 added");
      assertDeepEqual(parsed.removed, ["b.example.com"], "Diff 1->3 removed");
      return `Multi-date diff ${s1.json.id}->${s3.json.id} accurate`;
    },
  },

  // F10: AI Executive Report (5)
  {
    meta: { id: "T1-F10-01", tier: 1, features: ["F10"], surface: "api", title: "POST /api/analyze generates 3-section Spanish Markdown report" },
    run: async (ctx) => {
      const report = await getOrCreateValidScanReport(ctx);
      const res = await postAnalyze(ctx.mainApi.url, report);
      assertEqual(res.status, 200, `Analyze failed: ${res.text}`);
      const body = res.json as { markdown: string; generatedAt: string };
      assert(body.markdown.includes("Resumen Ejecutivo"), "Missing Resumen Ejecutivo");
      assert(body.markdown.includes("Top 3 Riesgos"), "Missing Top 3 Riesgos");
      assert(/Remediaci[oó]n/i.test(body.markdown), "Missing Remediación");
      assertIsoTimestamp(body.generatedAt, "generatedAt");
      return "3-section Spanish Markdown report verified";
    },
  },
  {
    meta: { id: "T1-F10-02", tier: 1, features: ["F10"], surface: "api", title: "LLM client sends Bearer token, model, max_tokens, and <telemetry_data> tags" },
    run: async (ctx) => {
      const report = await getOrCreateValidScanReport(ctx);
      ctx.mocks.llm.setState({ resetRequests: true });
      const res = await postAnalyze(ctx.mainApi.url, report);
      assertEqual(res.status, 200, "Analyze status");
      assertEqual(ctx.mocks.llm.requests.length, 1, "Mock LLM request count");
      const req = ctx.mocks.llm.requests[0];
      assertEqual(req.method, "POST", "LLM HTTP method");
      assertEqual(req.headers.authorization, "Bearer e2e-mock-secret-key", "Bearer Authorization header");
      assert(req.headers["content-type"]?.includes("application/json"), "Content-Type application/json");
      const body = req.bodyJson as { model?: string; max_tokens?: number; messages?: Array<{ content: string }> };
      assertEqual(body.model, "llama-3.3-70b-versatile", "LLM model");
      assert(typeof body.max_tokens === "number" && body.max_tokens > 0, "max_tokens > 0");
      const allContent = (body.messages ?? []).map((m) => m.content).join("\n");
      assert(
        allContent.includes("<telemetry_data>") && allContent.includes("</telemetry_data>"),
        "LLM prompt must wrap telemetry in <telemetry_data>...</telemetry_data>"
      );
      return "Verified Bearer auth, model, max_tokens, and <telemetry_data> isolation";
    },
  },
  {
    meta: { id: "T1-F10-03", tier: 1, features: ["F10"], surface: "api", title: "Custom OpenRouter-style LLM_API_URL path and LLM_MODEL respected" },
    run: async (ctx) => {
      const customApi = await spawnApiServer({
        llmApiUrl: ctx.mocks.llm.urlForPath("/openrouter/api/v1/chat/completions"),
        llmApiKey: "openrouter-key",
        llmModel: "meta-llama/llama-3.3-70b-instruct",
      });
      try {
        ctx.mocks.llm.setState({ resetRequests: true });
        const res = await postAnalyze(customApi.url, makeValidScanReportFixture());
        assertEqual(res.status, 200, `Custom LLM analyze failed: ${res.text}`);
        assertEqual(ctx.mocks.llm.requests.length, 1, "Custom LLM call count");
        assert(
          ctx.mocks.llm.requests[0].path.includes("/openrouter/api/v1/chat/completions"),
          `Expected OpenRouter path, got ${ctx.mocks.llm.requests[0].path}`
        );
        const body = ctx.mocks.llm.requests[0].bodyJson as { model?: string };
        assertEqual(body.model, "meta-llama/llama-3.3-70b-instruct", "Custom LLM_MODEL");
      } finally {
        await customApi.stop();
      }
      return "Custom OpenRouter path and LLM_MODEL verified";
    },
  },
  {
    meta: { id: "T1-F10-04", tier: 1, features: ["F10"], surface: "api", title: "GET /health llmConfigured accurately reflects LLM_API_KEY presence" },
    run: async (ctx) => {
      const noKey = await httpJson(`${ctx.noKeyApi.url}/health`);
      assertEqual(noKey.status, 200, "noKeyApi /health");
      assertHealthPayload(noKey.json, false);

      const withKey = await httpJson(`${ctx.mainApi.url}/health`);
      assertEqual(withKey.status, 200, "mainApi /health");
      assertHealthPayload(withKey.json, true);
      return "noKey llmConfigured=false, mainApi llmConfigured=true";
    },
  },
  {
    meta: { id: "T1-F10-05", tier: 1, features: ["F10"], surface: "api", title: "POST /api/analyze handles clean minimal ScanReport with empty arrays" },
    run: async (ctx) => {
      const minimal = makeValidScanReportFixture({
        riskScore: 0,
        riskLevel: "low",
        warnings: [],
        crt: { subdomains: [], total: 0 },
        dns: {
          a: [],
          aaaa: [],
          mx: [],
          ns: [],
          txt: [],
          spf: { present: true, record: "v=spf1 -all", policy: "strict", detail: "OK" },
          dmarc: { present: true, record: "v=DMARC1; p=reject", policy: "reject", detail: "OK" },
        },
        http: {
          ...makeValidScanReportFixture().http,
          missingCount: 0,
        },
      });
      const res = await postAnalyze(ctx.mainApi.url, minimal);
      assertEqual(res.status, 200, `Minimal analyze failed: ${res.text}`);
      return "Minimal empty-array ScanReport analyzed cleanly";
    },
  },

  // F11: Hono API Server & Middlewares (5)
  {
    meta: { id: "T1-F11-01", tier: 1, features: ["F11"], surface: "api", title: "/health and /api/health return identical JSON schema and Content-Type" },
    run: async (ctx) => {
      const r1 = await httpJson(`${ctx.mainApi.url}/health`);
      const r2 = await httpJson(`${ctx.mainApi.url}/api/health`);
      assertEqual(r1.status, 200, "/health");
      assertEqual(r2.status, 200, "/api/health");
      assert(r1.headers.get("content-type")?.includes("application/json"), "JSON content-type on /health");
      assert(r2.headers.get("content-type")?.includes("application/json"), "JSON content-type on /api/health");
      assertDeepEqual(
        Object.keys(r1.json as object).sort(),
        Object.keys(r2.json as object).sort(),
        "Health keys parity"
      );
      return "/health and /api/health schema parity verified";
    },
  },
  {
    meta: { id: "T1-F11-02", tier: 1, features: ["F11"], surface: "api", title: "CORS_ORIGIN supports comma-separated allowed origins" },
    run: async () => {
      const corsApi = await spawnApiServer({
        corsOrigin: "http://localhost:5173,https://app.example.com",
      });
      try {
        const opt = await fetch(`${corsApi.url}/api/scan`, {
          method: "OPTIONS",
          headers: {
            Origin: "https://app.example.com",
            "Access-Control-Request-Method": "POST",
          },
        });
        assert(opt.status === 204 || opt.status === 200, `OPTIONS expected 204/200, got ${opt.status}`);
        assertEqual(
          opt.headers.get("access-control-allow-origin"),
          "https://app.example.com",
          "Preflight ACAO"
        );
        const get = await fetch(`${corsApi.url}/health`, {
          headers: { Origin: "https://app.example.com" },
        });
        assertEqual(
          get.headers.get("access-control-allow-origin"),
          "https://app.example.com",
          "GET /health ACAO"
        );
      } finally {
        await corsApi.stop();
      }
      return "Multi-origin CORS verified";
    },
  },
  {
    meta: { id: "T1-F11-03", tier: 1, features: ["F11"], surface: "api", title: "Hono secureHeaders emits nosniff, X-Frame-Options, and Referrer-Policy" },
    run: async (ctx) => {
      const res = await fetch(`${ctx.mainApi.url}/health`);
      assertEqual(res.status, 200, "/health status");
      assertEqual(res.headers.get("x-content-type-options"), "nosniff", "X-Content-Type-Options");
      assert(res.headers.get("x-frame-options") !== null, "X-Frame-Options must be set");
      assert(res.headers.get("referrer-policy") !== null, "Referrer-Policy must be set");
      return "secureHeaders verified on API responses";
    },
  },
  {
    meta: { id: "T1-F11-04", tier: 1, features: ["F11"], surface: "api", title: "Rate limit honors configured RATE_LIMIT_MAX quota before returning 429 RATE_LIMITED" },
    run: async (ctx) => {
      const rlApi = await spawnApiServer({
        llmApiUrl: ctx.mocks.llm.url,
        llmApiKey: "rl-key",
        rateLimitMax: 3,
        rateLimitWindowMs: 30_000,
      });
      try {
        const rep = makeValidScanReportFixture();
        for (let i = 1; i <= 3; i++) {
          const res = await postAnalyze(rlApi.url, rep);
          assertEqual(res.status, 200, `Request ${i}/3 within RATE_LIMIT_MAX=3`);
          const limitHdr = res.headers.get("x-ratelimit-limit") ?? res.headers.get("ratelimit-limit");
          if (limitHdr !== null) {
            const parsed = Number(limitHdr);
            assert(Number.isInteger(parsed) && parsed >= 3, `Invalid optional rate-limit limit header: ${limitHdr}`);
          }
        }
        const r4 = await postAnalyze(rlApi.url, rep);
        assertErrorCode(r4.status, r4.json, [429], ["RATE_LIMITED"], "4th request exceeds RATE_LIMIT_MAX=3");
        const body = r4.json as { retryAfter?: number };
        assert(typeof body.retryAfter === "number" && body.retryAfter >= 1, "retryAfter >= 1");
        const retryHdr = Number(r4.headers.get("retry-after"));
        assert(!Number.isNaN(retryHdr) && retryHdr >= 1, `Invalid Retry-After header: ${r4.headers.get("retry-after")}`);
      } finally {
        await rlApi.stop();
      }
      return "RATE_LIMIT_MAX=3 allowed 3 requests and returned 429 RATE_LIMITED on 4th";
    },
  },
  {
    meta: { id: "T1-F11-05", tier: 1, features: ["F11"], surface: "api", title: "/api/history/diff route takes precedence over /api/history/:id" },
    run: async (ctx) => {
      const res = await httpJson(`${ctx.mainApi.url}/api/history/diff?fromId=99991&toId=99992`);
      assertEqual(res.status, 404, `Expected 404 NOT_FOUND from diff handler (not 400 from :id), got ${res.status}`);
      assertErrorCode(res.status, res.json, [404], ["NOT_FOUND"], "diff route precedence");
      return "/api/history/diff routed cleanly ahead of /:id";
    },
  },

  // F12: Backend Security & Unit Tests (5)
  {
    meta: { id: "T1-F12-01", tier: 1, features: ["F12"], surface: "cli", title: "bun --filter api test passes with zero failures" },
    run: async () => {
      const res = await runCli("bun", ["--filter", "api", "test"], { timeoutMs: 30_000 });
      assertEqual(res.exitCode, 0, `api test failed:\n${res.stdout}\n${res.stderr}`);
      assert(/\b0 fail\b/.test(res.stdout + res.stderr), "Expected '0 fail' in bun test output");
      return `bun --filter api test exit 0 in ${res.durationMs}ms`;
    },
  },
  {
    meta: { id: "T1-F12-02", tier: 1, features: ["F12"], surface: "cli", title: "bun test in apps/api executes multiple unit & security suites" },
    run: async () => {
      const res = await runCli("bun", ["test"], { cwd: join(REPO_ROOT, "apps/api"), timeoutMs: 30_000 });
      assertEqual(res.exitCode, 0, `bun test failed:\n${res.stderr}`);
      const combined = res.stdout + "\n" + res.stderr;
      const testFiles = (combined.match(/\.test\.ts:/g) ?? []).length;
      assert(testFiles >= 2, `Expected multiple .test.ts suites, observed ${testFiles}`);
      return `Executed ${testFiles} backend test suites with exit 0`;
    },
  },
  {
    meta: { id: "T1-F12-03", tier: 1, features: ["F12"], surface: "cli", title: "Back-to-back api test runs produce deterministic pass counts" },
    run: async () => {
      const r1 = await runCli("bun", ["--filter", "api", "test"], { timeoutMs: 30_000 });
      const r2 = await runCli("bun", ["--filter", "api", "test"], { timeoutMs: 30_000 });
      assertEqual(r1.exitCode, 0, "Run 1 exit code");
      assertEqual(r2.exitCode, 0, "Run 2 exit code");
      const m1 = (r1.stdout + r1.stderr).match(/(\d+)\s+pass/);
      const m2 = (r2.stdout + r2.stderr).match(/(\d+)\s+pass/);
      assert(m1 && m2, "Expected pass counts in both runs");
      assertEqual(m1[1], m2[1], "Deterministic pass count across back-to-back runs");
      return `Deterministic pass count=${m1[1]} across 2 runs`;
    },
  },
  {
    meta: { id: "T1-F12-04", tier: 1, features: ["F12"], surface: "cli", title: "Root bun run test matches apps/api bun test count" },
    run: async () => {
      const rootRun = await runCli("bun", ["run", "test"], { timeoutMs: 30_000 });
      const apiRun = await runCli("bun", ["test"], { cwd: join(REPO_ROOT, "apps/api"), timeoutMs: 30_000 });
      assertEqual(rootRun.exitCode, 0, "Root test exit");
      assertEqual(apiRun.exitCode, 0, "Api test exit");
      const m1 = (rootRun.stdout + rootRun.stderr).match(/(\d+)\s+pass/);
      const m2 = (apiRun.stdout + apiRun.stderr).match(/(\d+)\s+pass/);
      assert(m1 && m2 && m1[1] === m2[1], "Pass count parity between root and apps/api");
      return `Parity confirmed (${m1[1]} pass)`;
    },
  },
  {
    meta: { id: "T1-F12-05", tier: 1, features: ["F12"], surface: "cli", title: "Backend tests run offline without LLM_API_KEY in under 15s" },
    run: async () => {
      const res = await runCli("bun", ["--filter", "api", "test"], {
        env: { LLM_API_KEY: "" },
        timeoutMs: 15_000,
      });
      assertEqual(res.exitCode, 0, `Offline test run failed: ${res.stderr}`);
      assert(res.durationMs < 15_000, `Expected <15s, took ${res.durationMs}ms`);
      return `Completed in ${res.durationMs}ms with LLM_API_KEY=""`;
    },
  },

  // F16: Portfolio English README & Threat Model (5)
  {
    meta: { id: "T1-F16-01", tier: 1, features: ["F16"], surface: "docs", title: "Root English README.md exists and is substantive" },
    run: async () => {
      const readmePath = join(REPO_ROOT, "README.md");
      assert(existsSync(readmePath), "README.md must exist at repo root");
      const content = readFileSync(readmePath, "utf8");
      assert(content.length > 1500, `README.md too short (${content.length} bytes)`);
      assert(/^#\s+.+/m.test(content), "README.md must start with Markdown H1 heading");
      return `README.md verified (${content.length} bytes)`;
    },
  },
  {
    meta: { id: "T1-F16-02", tier: 1, features: ["F16"], surface: "docs", title: "README.md documents monorepo architecture and OSINT modules" },
    run: async () => {
      const content = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
      for (const token of ["apps/api", "apps/web", "Hono", "Zod", "bun:sqlite", "Svelte", "Tailwind", "crt.sh", "DNS"]) {
        assert(content.toLowerCase().includes(token.toLowerCase()), `README.md missing architecture token: ${token}`);
      }
      return "README.md documents full monorepo stack and passive OSINT modules";
    },
  },
  {
    meta: { id: "T1-F16-03", tier: 1, features: ["F16"], surface: "docs", title: "README.md documents workspace commands and all .env.example variables" },
    run: async () => {
      const content = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
      for (const cmd of ["bun install", "bun run dev", "bun run check", "bun run test", "bun run build"]) {
        assert(content.includes(cmd), `README.md missing script command: ${cmd}`);
      }
      for (const envVar of ["PORT", "CORS_ORIGIN", "LLM_API_URL", "LLM_API_KEY", "LLM_MODEL", "DB_PATH"]) {
        assert(content.includes(envVar), `README.md missing env var: ${envVar}`);
      }
      return "README.md scripts and environment variables verified";
    },
  },
  {
    meta: { id: "T1-F16-04", tier: 1, features: ["F16"], surface: "docs", title: "README.md documents API routes and key error status codes" },
    run: async () => {
      const content = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
      for (const route of ["/health", "/api/scan", "/api/analyze", "/api/history", "/api/history/diff", "422", "503"]) {
        assert(content.includes(route), `README.md missing API detail: ${route}`);
      }
      return "README.md API reference verified";
    },
  },
  {
    meta: { id: "T1-F16-05", tier: 1, features: ["F16"], surface: "docs", title: "README.md contains rigorous Threat Model & Security Controls section" },
    run: async () => {
      const content = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
      assert(/threat model\s*&\s*security controls/i.test(content), "Missing 'Threat Model & Security Controls' section");
      for (const kw of ["SSRF", "CIDR", "redirect", "telemetry_data", "bodyLimit", "CORS"]) {
        assert(content.toLowerCase().includes(kw.toLowerCase()), `Threat Model missing keyword: ${kw}`);
      }
      assert(/rate\s*limit/i.test(content), "Threat Model missing rate limit discussion");
      return "Threat Model & Security Controls verified";
    },
  },

  // F17: Opaque-Box E2E Suite & Final Hardening (5)
  {
    meta: { id: "T1-F17-01", tier: 1, features: ["F17"], surface: "cli", title: "E2E runner CLI flags (--inventory, run.sh, --help, ui_runner --list-json)" },
    run: async () => {
      // Never spawn --tier 1 from inside Tier 1 to avoid infinite recursion
      const inv = await runCli("bun", ["tests/e2e/run.ts", "--inventory"]);
      assertEqual(inv.exitCode, 0, `run.ts --inventory failed: ${inv.stderr}`);
      const shInv = await runCli("./tests/e2e/run.sh", ["--inventory"]);
      assertEqual(shInv.exitCode, 0, `run.sh --inventory failed: ${shInv.stderr}`);
      const help = await runCli("bun", ["tests/e2e/run.ts", "--help"]);
      assertEqual(help.exitCode, 0, `run.ts --help failed: ${help.stderr}`);
      const pyList = await runCli("python3", ["tests/e2e/ui_runner.py", "--list-json"]);
      assertEqual(pyList.exitCode, 0, `ui_runner.py --list-json failed: ${pyList.stderr}`);
      return "run.ts, run.sh, --help, and ui_runner.py --list-json verified";
    },
  },
  {
    meta: { id: "T1-F17-02", tier: 1, features: ["F17"], surface: "cli", title: "E2E --inventory --json confirms thresholds, F1..F17 counts, and 0 duplicates" },
    run: async () => {
      const inv = await runCli("bun", ["tests/e2e/run.ts", "--inventory", "--json"]);
      assertEqual(inv.exitCode, 0, `Inventory JSON failed: ${inv.stderr}`);
      const data = JSON.parse(inv.stdout) as {
        totals: { tier1: number; tier2: number; tier3: number; tier4: number; all: number };
        duplicateIds: string[];
        byFeature: Record<string, { tier1: number; tier2: number }>;
      };
      assertEqual(data.duplicateIds.length, 0, "Duplicate IDs must be 0");
      assert(data.totals.tier1 >= 85, `Tier 1 total ${data.totals.tier1} < 85`);
      assert(data.totals.tier2 >= 85, `Tier 2 total ${data.totals.tier2} < 85`);
      assert(data.totals.tier3 >= 17, `Tier 3 total ${data.totals.tier3} < 17`);
      assert(data.totals.tier4 >= 9, `Tier 4 total ${data.totals.tier4} < 9`);
      assert(data.totals.all >= 196, `Total ${data.totals.all} < 196`);
      for (const [f, counts] of Object.entries(data.byFeature)) {
        assert(counts.tier1 >= 5, `${f} tier1 ${counts.tier1} < 5`);
        assert(counts.tier2 >= 5, `${f} tier2 ${counts.tier2} < 5`);
      }
      return `Inventory totals verified: T1=${data.totals.tier1} T2=${data.totals.tier2} T3=${data.totals.tier3} T4=${data.totals.tier4} All=${data.totals.all}`;
    },
  },
  {
    meta: { id: "T1-F17-03", tier: 1, features: ["F17"], surface: "cli", title: "E2E --self-test --json validates harness, mocks, Playwright, and contrast" },
    run: async () => {
      const st = await runCli("bun", ["tests/e2e/run.ts", "--self-test", "--json"], { timeoutMs: 60_000 });
      assertEqual(st.exitCode, 0, `run.ts --self-test failed:\n${st.stdout}\n${st.stderr}`);
      const parsed = JSON.parse(st.stdout) as { ok?: boolean; checks?: unknown[] };
      assertEqual(parsed.ok, true, "--self-test ok flag");
      return `Self-test passed (${(parsed.checks ?? []).length} checks)`;
    },
  },
  {
    meta: { id: "T1-F17-04", tier: 1, features: ["F17"], surface: "cli", title: "Repository remains clean of sqlite/agents/dirty files after E2E ops" },
    run: async () => {
      const status = await runCli("git", ["status", "--porcelain"]);
      assertEqual(status.exitCode, 0, "git status");
      const dirtyLines = status.stdout
        .split(/\r?\n/)
        .map((l) => l.trimEnd())
        .filter((l) => l.length > 0 && !isAllowedUntrackedDoc(l));
      assertEqual(dirtyLines.length, 0, `Dirty/untracked repo artifacts found: ${JSON.stringify(dirtyLines)}`);
      for (const dir of [REPO_ROOT, join(REPO_ROOT, "apps/api")]) {
        const entries = readdirSync(dir);
        for (const e of entries) {
          assert(!e.includes(".sqlite") && e !== ".agents", `Forbidden artifact ${e} found in ${dir}`);
        }
      }
      return "Clean git status and zero .sqlite/.agents artifacts";
    },
  },
  {
    meta: { id: "T1-F17-05", tier: 1, features: ["F17"], surface: "docs", title: "TEST_INFRA.md and TEST_READY.md accurately document E2E suite" },
    run: async () => {
      for (const docName of ["TEST_INFRA.md", "TEST_READY.md"]) {
        const p = join(REPO_ROOT, docName);
        assert(existsSync(p), `${docName} must exist at repo root`);
        const content = readFileSync(p, "utf8");
        assert(content.length > 300, `${docName} must be substantive`);
        assert(content.includes("run.ts"), `${docName} must document tests/e2e/run.ts`);
      }
      return "TEST_INFRA.md and TEST_READY.md verified";
    },
  },
];

export function getTier1ApiCliMetadata(): E2ETestMeta[] {
  return TIER1_CASES.map((c) => c.meta);
}

export async function runTier1ApiCliTests(ctx: SharedApiSuiteContext): Promise<E2ETestResult[]> {
  return runCases(TIER1_CASES, ctx);
}
