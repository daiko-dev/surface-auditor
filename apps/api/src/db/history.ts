import { Database } from 'bun:sqlite';
import type { ScanReport, SubdomainDiff } from '../schemas';

const dbPath = process.env.DB_PATH || './surface-auditor.sqlite';
const db = new Database(dbPath, { create: true });

db.run(`
  CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    subdomains_json TEXT NOT NULL,
    report_json TEXT NOT NULL
  )
`);

db.run(`CREATE INDEX IF NOT EXISTS idx_scans_domain_date ON scans (domain, id DESC)`);

export interface HistorySummary {
  id: number;
  domain: string;
  scannedAt: string;
  riskScore: number;
  riskLevel: string;
  subdomainCount: number;
}

export function getPreviousSubdomains(domain: string): {
  scannedAt: string;
  subdomains: string[];
} | null {
  const row = db
    .query<{ scanned_at: string; subdomains_json: string }, [string]>(
      `SELECT scanned_at, subdomains_json FROM scans WHERE domain = ? ORDER BY id DESC LIMIT 1`
    )
    .get(domain);

  if (!row) return null;

  try {
    return {
      scannedAt: row.scanned_at,
      subdomains: JSON.parse(row.subdomains_json) as string[]
    };
  } catch {
    return null;
  }
}

export function computeSubdomainDiff(
  previous: { scannedAt: string; subdomains: string[] } | null,
  currentSubdomains: string[]
): SubdomainDiff | null {
  if (!previous) return null;

  const prevSet = new Set(previous.subdomains);
  const currSet = new Set(currentSubdomains);

  const added = currentSubdomains.filter((s) => !prevSet.has(s));
  const removed = previous.subdomains.filter((s) => !currSet.has(s));

  return {
    previousScanAt: previous.scannedAt,
    added,
    removed
  };
}

export function saveScan(report: ScanReport): number {
  const result = db
    .query(
      `INSERT INTO scans (domain, scanned_at, risk_score, risk_level, subdomains_json, report_json)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(
      report.domain,
      report.scannedAt,
      report.riskScore,
      report.riskLevel,
      JSON.stringify(report.crt.subdomains),
      JSON.stringify(report)
    );

  return Number(result.lastInsertRowid);
}

export function listRecentScans(limit = 15): HistorySummary[] {
  const rows = db
    .query<
      {
        id: number;
        domain: string;
        scanned_at: string;
        risk_score: number;
        risk_level: string;
        subdomains_json: string;
      },
      [number]
    >(
      `SELECT id, domain, scanned_at, risk_score, risk_level, subdomains_json
       FROM scans ORDER BY id DESC LIMIT ?`
    )
    .all(limit);

  return rows.map((r) => {
    let subdomainCount = 0;
    try {
      subdomainCount = (JSON.parse(r.subdomains_json) as string[]).length;
    } catch {
      subdomainCount = 0;
    }
    return {
      id: r.id,
      domain: r.domain,
      scannedAt: r.scanned_at,
      riskScore: r.risk_score,
      riskLevel: r.risk_level,
      subdomainCount
    };
  });
}

export function getScanById(id: number): ScanReport | null {
  const row = db
    .query<{ report_json: string }, [number]>(`SELECT report_json FROM scans WHERE id = ?`)
    .get(id);

  if (!row) return null;
  try {
    return JSON.parse(row.report_json) as ScanReport;
  } catch {
    return null;
  }
}
