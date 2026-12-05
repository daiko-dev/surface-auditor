import { spawn, type ChildProcess } from "node:child_process";
import { resolve } from "node:path";
import { allocateFreePort } from "./ports.ts";
import { createTempDbDir, resolveTempBaseDir } from "./tempdb.ts";

export const REPO_ROOT = resolve(import.meta.dir, "../../..");

const activeChildPids = new Set<number>();
const activeCleanupFns = new Set<() => void>();
let signalHooksRegistered = false;

function killPidGroup(pid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {
      // Process already exited.
    }
  }
}

export function registerGlobalCleanupHooks(): void {
  if (signalHooksRegistered) return;
  signalHooksRegistered = true;

  const cleanupAllSync = () => {
    for (const pid of activeChildPids) {
      killPidGroup(pid, "SIGKILL");
    }
    activeChildPids.clear();
    for (const fn of activeCleanupFns) {
      try {
        fn();
      } catch {
        // Ignore cleanup errors during shutdown.
      }
    }
    activeCleanupFns.clear();
  };

  process.on("exit", cleanupAllSync);
  process.on("SIGINT", () => {
    cleanupAllSync();
    process.exit(130);
  });
  process.on("SIGTERM", () => {
    cleanupAllSync();
    process.exit(143);
  });
}

async function terminateChild(child: ChildProcess): Promise<void> {
  const pid = child.pid;
  if (!pid) return;
  activeChildPids.delete(pid);

  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }

  const exitPromise = new Promise<void>((resolveExit) => {
    child.once("exit", () => resolveExit());
  });

  killPidGroup(pid, "SIGTERM");

  const finishedGracefully = await Promise.race([
    exitPromise.then(() => true),
    Bun.sleep(1500).then(() => false),
  ]);

  if (!finishedGracefully) {
    killPidGroup(pid, "SIGKILL");
    await Promise.race([exitPromise, Bun.sleep(1000)]);
  }
}

function buildSanitizedEnv(overrides: Record<string, string | undefined>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  if (!env.PYTHONPYCACHEPREFIX) {
    env.PYTHONPYCACHEPREFIX = `${resolveTempBaseDir()}/surface-auditor-pycache`;
  }
  if (!env.PYTHONDONTWRITEBYTECODE) {
    env.PYTHONDONTWRITEBYTECODE = "1";
  }
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }
  return env;
}

export interface ApiServerOptions {
  dbPath?: string;
  corsOrigin?: string;
  crtApiUrl?: string;
  dohApiUrl?: string;
  llmApiUrl?: string;
  llmApiKey?: string;
  llmModel?: string;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  trustProxy?: boolean;
  extraEnv?: Record<string, string | undefined>;
}

export interface ApiServerHandle {
  port: number;
  url: string;
  dbPath: string;
  dbDir: string | null;
  getLogs: () => string;
  stop: () => Promise<void>;
}

export async function spawnApiServer(options: ApiServerOptions = {}): Promise<ApiServerHandle> {
  registerGlobalCleanupHooks();
  const port = await allocateFreePort("127.0.0.1");

  let dbDir: string | null = null;
  let dbPath = options.dbPath;
  let tempCleanup: (() => void) | null = null;
  if (!dbPath) {
    const tempDb = createTempDbDir("sa-e2e-api-");
    dbDir = tempDb.dir;
    dbPath = tempDb.dbPath;
    tempCleanup = tempDb.cleanup;
    activeCleanupFns.add(tempCleanup);
  }

  const env = buildSanitizedEnv({
    PORT: String(port),
    DB_PATH: dbPath,
    CORS_ORIGIN: options.corsOrigin ?? "http://127.0.0.1:5173,http://localhost:5173",
    CRT_API_URL: options.crtApiUrl,
    DOH_API_URL: options.dohApiUrl,
    LLM_API_URL: options.llmApiUrl,
    LLM_API_KEY: options.llmApiKey,
    LLM_MODEL: options.llmModel ?? "llama-3.3-70b-versatile",
    RATE_LIMIT_MAX: options.rateLimitMax !== undefined ? String(options.rateLimitMax) : "1000",
    RATE_LIMIT_WINDOW_MS:
      options.rateLimitWindowMs !== undefined ? String(options.rateLimitWindowMs) : "60000",
    TRUST_PROXY: options.trustProxy !== undefined ? String(options.trustProxy) : undefined,
    ...(options.extraEnv ?? {}),
  });

  const child = spawn("bun", ["--filter", "api", "start"], {
    cwd: REPO_ROOT,
    env,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });

  if (child.pid) activeChildPids.add(child.pid);

  const lines: string[] = [];
  const pushChunk = (prefix: string, chunk: Buffer) => {
    const text = chunk.toString("utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line) {
        lines.push(`${prefix}${line}`);
        if (lines.length > 250) lines.shift();
      }
    }
  };
  child.stdout?.on("data", (d: Buffer) => pushChunk("", d));
  child.stderr?.on("data", (d: Buffer) => pushChunk("[stderr] ", d));

  let earlyExitReason: string | null = null;
  child.once("exit", (code, signal) => {
    earlyExitReason = `exited with code=${String(code)} signal=${String(signal)}`;
  });

  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (earlyExitReason) {
      await terminateChild(child);
      if (tempCleanup) {
        activeCleanupFns.delete(tempCleanup);
        tempCleanup();
      }
      throw new Error(`API server failed to boot (${earlyExitReason}):\n${lines.join("\n")}`);
    }
    try {
      const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(500) });
      if (res.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // Server still booting.
    }
    await Bun.sleep(100);
  }

  if (!ready) {
    await terminateChild(child);
    if (tempCleanup) {
      activeCleanupFns.delete(tempCleanup);
      tempCleanup();
    }
    throw new Error(`API server readiness timed out on ${url}:\n${lines.join("\n")}`);
  }

  return {
    port,
    url,
    dbPath,
    dbDir,
    getLogs: () => lines.join("\n"),
    stop: async () => {
      await terminateChild(child);
      if (tempCleanup) {
        activeCleanupFns.delete(tempCleanup);
        tempCleanup();
      }
    },
  };
}

export interface WebServerOptions {
  apiUrl: string;
}

export interface WebServerHandle {
  port: number;
  url: string;
  getLogs: () => string;
  stop: () => Promise<void>;
}

export async function spawnWebServer(options: WebServerOptions): Promise<WebServerHandle> {
  registerGlobalCleanupHooks();
  const port = await allocateFreePort("127.0.0.1");

  const env = buildSanitizedEnv({
    VITE_API_URL: options.apiUrl,
  });

  // Never run Vite with --bun or bunx; bun --filter invokes ./node_modules/.bin/vite under Node.
  const child = spawn(
    "bun",
    ["--filter", "web", "dev", "--", "--host", "127.0.0.1", "--port", String(port), "--strictPort", "--bypass-lock"],
    {
      cwd: REPO_ROOT,
      env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    }
  );

  if (child.pid) activeChildPids.add(child.pid);

  const lines: string[] = [];
  const pushChunk = (prefix: string, chunk: Buffer) => {
    const text = chunk.toString("utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line) {
        lines.push(`${prefix}${line}`);
        if (lines.length > 250) lines.shift();
      }
    }
  };
  child.stdout?.on("data", (d: Buffer) => pushChunk("", d));
  child.stderr?.on("data", (d: Buffer) => pushChunk("[stderr] ", d));

  let earlyExitReason: string | null = null;
  child.once("exit", (code, signal) => {
    earlyExitReason = `exited with code=${String(code)} signal=${String(signal)}`;
  });

  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 25_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (earlyExitReason) {
      await terminateChild(child);
      throw new Error(`Web server failed to boot (${earlyExitReason}):\n${lines.join("\n")}`);
    }
    try {
      const res = await fetch(`${url}/`, { signal: AbortSignal.timeout(1000) });
      if (res.status >= 200 && res.status < 500) {
        ready = true;
        break;
      }
    } catch {
      // Vite still booting.
    }
    await Bun.sleep(150);
  }

  if (!ready) {
    await terminateChild(child);
    throw new Error(`Web server readiness timed out on ${url}:\n${lines.join("\n")}`);
  }

  return {
    port,
    url,
    getLogs: () => lines.join("\n"),
    stop: async () => {
      await terminateChild(child);
    },
  };
}

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
}

export async function runCli(
  command: string,
  args: string[],
  options: {
    cwd?: string;
    env?: Record<string, string | undefined>;
    timeoutMs?: number;
  } = {}
): Promise<CliResult> {
  const start = Date.now();
  const cwd = options.cwd ?? REPO_ROOT;
  const env = buildSanitizedEnv(options.env ?? {});
  const timeoutMs = options.timeoutMs ?? 60_000;

  return new Promise<CliResult>((resolveResult, reject) => {
    const child = spawn(command, args, {
      cwd,
      env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (child.pid) activeChildPids.add(child.pid);

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout?.on("data", (d: Buffer) => outChunks.push(d));
    child.stderr?.on("data", (d: Buffer) => errChunks.push(d));

    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid) killPidGroup(child.pid, "SIGKILL");
    }, timeoutMs);

    child.once("error", (err) => {
      clearTimeout(timer);
      if (child.pid) activeChildPids.delete(child.pid);
      reject(err);
    });

    child.once("exit", (code) => {
      clearTimeout(timer);
      if (child.pid) activeChildPids.delete(child.pid);
      const stdout = Buffer.concat(outChunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      if (timedOut) {
        reject(new Error(`Command timed out after ${timeoutMs}ms: ${command} ${args.join(" ")}`));
        return;
      }
      resolveResult({
        exitCode: code ?? 1,
        stdout,
        stderr,
        durationMs: Date.now() - start,
      });
    });
  });
}
