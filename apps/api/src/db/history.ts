import { Database } from 'bun:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import type { ScanReport, SubdomainDiff } from '../schemas';

export type HistoryRiskLevel = ScanReport['riskLevel'];

export interface HistorySummary {
  id: number;
  domain: string;
  scannedAt: string;
  riskScore: number;
  riskLevel: HistoryRiskLevel;
  subdomainCount: number;
}

export interface ScanDiffResult {
  domain: string;
  fromId: number;
  toId: number;
  fromScannedAt: string;
  toScannedAt: string;
  added: string[];
  removed: string[];
}

export type HistoryDiffErrorCode = 'NOT_FOUND' | 'VALIDATION_ERROR';

export class HistoryDiffError extends Error {
  readonly code: HistoryDiffErrorCode;
  readonly status: 400 | 404;

  constructor(message: string, code: HistoryDiffErrorCode) {
    super(message);
    this.name = 'HistoryDiffError';
    this.code = code;
    this.status = code === 'NOT_FOUND' ? 404 : 400;
  }
}

const VALID_RISK_LEVELS = new Set<HistoryRiskLevel>(['low', 'medium', 'high', 'critical']);

let dbInstance: Database | null = null;
let currentDbPath: string | null = null;
let overrideDbPath: string | undefined;
let envAtOverride: string | undefined;

function isMemoryTarget(targetPath: string): boolean {
  return targetPath === ':memory:' || targetPath.startsWith('file::memory:');
}

function resolveDbPath(): string {
  if (overrideDbPath !== undefined) {
    // Clear stale test override if a caller subsequently changes DB_PATH in env.
    if (process.env.DB_PATH !== envAtOverride) {
      overrideDbPath = undefined;
      envAtOverride = undefined;
    } else {
      return overrideDbPath;
    }
  }
  return process.env.DB_PATH?.trim() || './surface-auditor.sqlite';
}

function ensureSchema(db: Database): void {
  db.query(
    `CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT NOT NULL,
      scanned_at TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      subdomains_json TEXT NOT NULL,
      report_json TEXT NOT NULL,
      crt_ok INTEGER NOT NULL DEFAULT 1
    )`
  ).run();

  const columns = db.query<{ name: string }, []>('PRAGMA table_info(scans)').all();
  if (!columns.some((col) => col.name === 'crt_ok')) {
    db.query('ALTER TABLE scans ADD COLUMN crt_ok INTEGER NOT NULL DEFAULT 1').run();
  }

  db.query('CREATE INDEX IF NOT EXISTS idx_scans_domain_date ON scans (domain, id DESC)').run();
  db.query(
    'CREATE INDEX IF NOT EXISTS idx_scans_domain_crt_date ON scans (domain, crt_ok, id DESC)'
  ).run();
}

function getDb(): Database {
  const targetPath = resolveDbPath();

  if (dbInstance && currentDbPath === targetPath) {
    return dbInstance;
  }

  if (dbInstance) {
    dbInstance.close(false);
    dbInstance = null;
    currentDbPath = null;
  }

  if (!isMemoryTarget(targetPath) && !targetPath.startsWith('file:')) {
    const parentDir = dirname(targetPath);
    // On Windows, mkdirSync('.') throws EEXIST even with recursive: true.
    if (parentDir && parentDir !== '.') {
      mkdirSync(parentDir, { recursive: true });
    }
  }

  const db = new Database(targetPath, { create: true });
  // Set busy_timeout before WAL because switching journal mode acquires a brief write lock.
  db.query('PRAGMA busy_timeout = 5000').run();
  if (!isMemoryTarget(targetPath)) {
    db.query('PRAGMA journal_mode = WAL').run();
  }

  ensureSchema(db);
  dbInstance = db;
  currentDbPath = targetPath;
  return db;
}

export function resetDbForTests(dbPath?: string): void {
  if (dbInstance) {
    dbInstance.close(false);
    dbInstance = null;
    currentDbPath = null;
  }

  const trimmed = dbPath?.trim();
  if (trimmed) {
    overrideDbPath = trimmed;
    envAtOverride = process.env.DB_PATH;
  } else {
    overrideDbPath = undefined;
    envAtOverride = undefined;
  }
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseSubdomainsJson(raw: string): string[] | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return null;
    return parsed.filter((item): item is string => typeof item === 'string');
  } catch {
    return null;
  }
}

function normalizeRiskLevel(raw: string): HistoryRiskLevel {
  return VALID_RISK_LEVELS.has(raw as HistoryRiskLevel) ? (raw as HistoryRiskLevel) : 'medium';
}

export function getPreviousSubdomains(domain: string): {
  scannedAt: string;
  subdomains: string[];
} | null {
  const db = getDb();
  const targetDomain = domain.trim().toLowerCase();

  const row = db
    .query<{ scanned_at: string; subdomains_json: string }, [string]>(
      `SELECT scanned_at, subdomains_json
       FROM scans
       WHERE domain = ? AND crt_ok = 1
       ORDER BY id DESC
       LIMIT 1`
    )
    .get(targetDomain);

  if (!row) return null;

  const subdomains = parseSubdomainsJson(row.subdomains_json);
  if (subdomains === null) return null;

  return {
    scannedAt: row.scanned_at,
    subdomains
  };
}

export function computeSubdomainDiff(
  current: string[],
  previous: { scannedAt: string; subdomains: string[] } | null,
  crtOk = true
): SubdomainDiff | null {
  if (!crtOk || !previous) return null;

  const prevSet = new Set(previous.subdomains);
  const currSet = new Set(current);

  const added = Array.from(currSet)
    .filter((sub) => !prevSet.has(sub))
    .sort(compareAscii);
  const removed = Array.from(prevSet)
    .filter((sub) => !currSet.has(sub))
    .sort(compareAscii);

  return {
    previousScanAt: previous.scannedAt,
    added,
    removed
  };
}

export function saveScan(report: ScanReport, crtOk = true): number {
  const db = getDb();
  const crtFlag = crtOk ? 1 : 0;
  const normalizedDomain = report.domain.trim().toLowerCase();

  // Use explicit BEGIN IMMEDIATE/COMMIT via db.query() so Bun finalizes all statements on close().
  db.query('BEGIN IMMEDIATE').run();
  let id: number;
  try {
    const result = db
      .query(
        `INSERT INTO scans (
          domain,
          scanned_at,
          risk_score,
          risk_level,
          subdomains_json,
          report_json,
          crt_ok
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        normalizedDomain,
        report.scannedAt,
        report.riskScore,
        report.riskLevel,
        JSON.stringify(report.crt.subdomains),
        JSON.stringify(report),
        crtFlag
      );

    id = Number(result.lastInsertRowid);
    const storedReport: ScanReport = { ...report, id };

    db.query('UPDATE scans SET report_json = ? WHERE id = ?').run(
      JSON.stringify(storedReport),
      id
    );
    db.query('COMMIT').run();
  } catch (err) {
    try {
      db.query('ROLLBACK').run();
    } catch {
      // Ignore secondary rollback errors when propagating the primary failure.
    }
    throw err;
  }

  report.id = id;
  return id;
}

export function listRecentScans(limit = 15): HistorySummary[] {
  const db = getDb();
  const safeLimit = Number.isFinite(limit) ? Math.min(100, Math.max(1, Math.trunc(limit))) : 15;

  const rows = db
    .query<
      {
        id: number;
        domain: string;
        scanned_at: string;
        risk_score: number;
        risk_level: string;
        subdomain_count: number;
      },
      [number]
    >(
      `SELECT
         id,
         domain,
         scanned_at,
         risk_score,
         risk_level,
         CASE
           WHEN json_valid(subdomains_json) AND json_type(subdomains_json) = 'array'
           THEN json_array_length(subdomains_json)
           ELSE 0
         END AS subdomain_count
       FROM scans
       ORDER BY id DESC
       LIMIT ?`
    )
    .all(safeLimit);

  return rows.map((row) => ({
    id: row.id,
    domain: row.domain,
    scannedAt: row.scanned_at,
    riskScore: row.risk_score,
    riskLevel: normalizeRiskLevel(row.risk_level),
    subdomainCount: row.subdomain_count
  }));
}

export function getScanById(id: number): ScanReport | null {
  if (!Number.isSafeInteger(id) || id <= 0) return null;

  const db = getDb();
  const row = db
    .query<{ id: number; report_json: string }, [number]>(
      'SELECT id, report_json FROM scans WHERE id = ?'
    )
    .get(id);

  if (!row) return null;

  try {
    const parsed: unknown = JSON.parse(row.report_json);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return { ...(parsed as ScanReport), id: row.id };
  } catch {
    return null;
  }
}

export function diffScans(fromId: number, toId: number): ScanDiffResult {
  if (
    !Number.isSafeInteger(fromId) ||
    fromId <= 0 ||
    !Number.isSafeInteger(toId) ||
    toId <= 0
  ) {
    throw new HistoryDiffError(
      'Los identificadores de escaneo deben ser enteros positivos válidos.',
      'VALIDATION_ERROR'
    );
  }

  const db = getDb();
  const selectRow = db.query<
    {
      id: number;
      domain: string;
      scanned_at: string;
      subdomains_json: string;
      crt_ok: number;
    },
    [number]
  >('SELECT id, domain, scanned_at, subdomains_json, crt_ok FROM scans WHERE id = ?');

  const fromRow = selectRow.get(fromId);
  const toRow = selectRow.get(toId);

  if (!fromRow || !toRow) {
    throw new HistoryDiffError('Uno o ambos escaneos solicitados no existen.', 'NOT_FOUND');
  }

  const fromDomain = fromRow.domain.trim().toLowerCase();
  const toDomain = toRow.domain.trim().toLowerCase();
  if (fromDomain !== toDomain) {
    throw new HistoryDiffError(
      'Los escaneos seleccionados pertenecen a dominios distintos.',
      'VALIDATION_ERROR'
    );
  }

  if (fromRow.crt_ok !== 1 || toRow.crt_ok !== 1) {
    throw new HistoryDiffError(
      'No es posible comparar subdominios cuando Certificate Transparency (crt.sh) falló en uno de los escaneos.',
      'VALIDATION_ERROR'
    );
  }

  const fromSubs = parseSubdomainsJson(fromRow.subdomains_json);
  const toSubs = parseSubdomainsJson(toRow.subdomains_json);
  if (fromSubs === null || toSubs === null) {
    throw new HistoryDiffError(
      'Los datos de subdominios almacenados en el historial son inválidos.',
      'VALIDATION_ERROR'
    );
  }

  const fromSet = new Set(fromSubs);
  const toSet = new Set(toSubs);

  const added = Array.from(toSet)
    .filter((sub) => !fromSet.has(sub))
    .sort(compareAscii);
  const removed = Array.from(fromSet)
    .filter((sub) => !toSet.has(sub))
    .sort(compareAscii);

  return {
    domain: fromDomain,
    fromId: fromRow.id,
    toId: toRow.id,
    fromScannedAt: fromRow.scanned_at,
    toScannedAt: toRow.scanned_at,
    added,
    removed
  };
}
