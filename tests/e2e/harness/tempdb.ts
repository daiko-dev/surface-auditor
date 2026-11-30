import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface TempDbContext {
  dir: string;
  dbPath: string;
  cleanup: () => void;
}

export function resolveTempBaseDir(): string {
  const envTmp = process.env.TMPDIR?.trim();
  return envTmp && envTmp.length > 0 ? envTmp : tmpdir();
}

export function createTempDbDir(prefix = "surface-auditor-e2e-"): TempDbContext {
  const base = resolveTempBaseDir();
  const dir = mkdtempSync(join(base, prefix));
  const dbPath = join(dir, "audit.sqlite");
  return {
    dir,
    dbPath,
    cleanup: () => cleanupTempDbDir(dir),
  };
}

export function cleanupTempDbDir(dir: string): void {
  if (!dir) return;
  if (existsSync(dir)) {
    rmSync(dir, { recursive: true, force: true });
  }
}
