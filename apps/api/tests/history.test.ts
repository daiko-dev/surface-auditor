import { afterEach, describe, expect, it } from 'bun:test';
import { Database } from 'bun:sqlite';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  computeSubdomainDiff,
  diffScans,
  getPreviousSubdomains,
  getScanById,
  HistoryDiffError,
  listRecentScans,
  resetDbForTests,
  saveScan
} from '../src/db/history';
import {
  DiffResponseSchema,
  HistoryListResponseSchema,
  ScanReportSchema,
  type ScanReport
} from '../src/schemas';

const ORIGINAL_DB_PATH = process.env.DB_PATH;
const tempDirs: string[] = [];

function makeTempDir(prefix = 'sa-history-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    domain: 'example.com',
    scannedAt: '2026-11-30T10:00:00.000Z',
    riskScore: 30,
    riskLevel: 'medium',
    warnings: [],
    crt: {
      subdomains: ['api.example.com', 'www.example.com'],
      total: 2
    },
    dns: {
      a: ['93.184.216.34'],
      aaaa: [],
      mx: [{ exchange: 'mail.example.com', priority: 10 }],
      ns: ['ns1.example.com'],
      txt: ['v=spf1 -all'],
      spf: {
        present: true,
        record: 'v=spf1 -all',
        policy: 'strict',
        detail: 'SPF estricto.'
      },
      dmarc: {
        present: true,
        record: 'v=DMARC1; p=reject',
        policy: 'reject',
        detail: 'DMARC estricto.'
      }
    },
    http: {
      url: 'https://example.com/',
      statusCode: 200,
      headers: [
        {
          name: 'strict-transport-security',
          present: true,
          value: 'max-age=31536000',
          severity: 'high',
          recommendation: 'HSTS activo.'
        }
      ],
      exposedStack: { server: null, poweredBy: null },
      missingCount: 0
    },
    ...overrides
  };
}

afterEach(() => {
  resetDbForTests();
  if (ORIGINAL_DB_PATH === undefined) {
    delete process.env.DB_PATH;
  } else {
    process.env.DB_PATH = ORIGINAL_DB_PATH;
  }

  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('db/history lazy init and file management', () => {
  it('does not open or create surface-auditor.sqlite on module import or resetDbForTests()', () => {
    const emptyCwd = makeTempDir('sa-lazy-');
    const historyModulePath = resolve(import.meta.dir, '../src/db/history.ts');
    const envCopy = { ...process.env };
    delete envCopy.DB_PATH;

    const proc = Bun.spawnSync(
      [
        process.execPath,
        '-e',
        `import { resetDbForTests } from ${JSON.stringify(historyModulePath)}; resetDbForTests();`
      ],
      { cwd: emptyCwd, env: envCopy }
    );

    expect(proc.exitCode).toBe(0);
    expect(readdirSync(emptyCwd)).toEqual([]);
  });

  it('auto-creates nested directories, enables WAL + busy_timeout, and cleans WAL/SHM on reset', () => {
    const dir = makeTempDir('sa-wal-');
    const nestedDb = join(dir, 'nested', 'state', 'scans.sqlite');
    process.env.DB_PATH = nestedDb;
    resetDbForTests();

    const id = saveScan(makeReport());
    expect(id).toBe(1);
    expect(existsSync(nestedDb)).toBe(true);

    // Inspect pragmas from a second handle while DB is open.
    const inspector = new Database(nestedDb, { readonly: true });
    try {
      const modeRow = inspector.query<{ journal_mode: string }, []>('PRAGMA journal_mode').get();
      expect(modeRow?.journal_mode.toLowerCase()).toBe('wal');
    } finally {
      inspector.close(false);
    }

    resetDbForTests();
    expect(existsSync(`${nestedDb}-wal`)).toBe(false);
    expect(existsSync(`${nestedDb}-shm`)).toBe(false);
  });

  it('waits across concurrent write locks using PRAGMA busy_timeout = 5000 instead of failing with a busy-lock error', async () => {
    const dir = makeTempDir('sa-busy-');
    const dbPath = join(dir, 'busy.sqlite');
    resetDbForTests(dbPath);
    saveScan(makeReport({ domain: 'init.example' }));

    const locker = Bun.spawn(
      [
        process.execPath,
        '-e',
        `
        import { Database } from 'bun:sqlite';
        const db = new Database(${JSON.stringify(dbPath)});
        db.query('BEGIN IMMEDIATE').run();
        db.query("INSERT INTO scans (domain, scanned_at, risk_score, risk_level, subdomains_json, report_json, crt_ok) VALUES ('lock.example', '2026-11-30T10:00:00.000Z', 0, 'low', '[]', '{}', 1)").run();
        console.log('LOCKED');
        await Bun.sleep(90);
        db.query('COMMIT').run();
        db.close(false);
        `
      ],
      { stdout: 'pipe', stderr: 'pipe' }
    );

    const reader = locker.stdout.getReader();
    let stdoutBuf = '';
    while (!stdoutBuf.includes('LOCKED')) {
      const { done, value } = await reader.read();
      if (done) break;
      stdoutBuf += new TextDecoder().decode(value);
    }
    reader.releaseLock();

    const start = Date.now();
    const id = saveScan(makeReport({ domain: 'after-lock.example' }));
    const elapsedMs = Date.now() - start;

    await locker.exited;
    expect(locker.exitCode).toBe(0);
    expect(id).toBe(3);
    expect(elapsedMs).toBeGreaterThanOrEqual(40);
  });

  it('auto-clears stale resetDbForTests override when process.env.DB_PATH changes', () => {
    const dir = makeTempDir('sa-override-');
    const dbFile = join(dir, 'switched.sqlite');
    resetDbForTests(':memory:');
    saveScan(makeReport({ domain: 'mem.example' }));

    process.env.DB_PATH = dbFile;
    expect(listRecentScans()).toEqual([]);

    const fileId = saveScan(makeReport({ domain: 'disk.example' }));
    expect(fileId).toBe(1);
    expect(listRecentScans().map((s) => s.domain)).toEqual(['disk.example']);
  });
});

describe('db/history legacy migration and crt_ok guards', () => {
  it('migrates legacy 7-column scans table lacking crt_ok while preserving rows', () => {
    const dir = makeTempDir('sa-legacy-');
    const legacyPath = join(dir, 'legacy.sqlite');
    const legacyDb = new Database(legacyPath, { create: true });

    try {
      legacyDb.run(`
        CREATE TABLE scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          domain TEXT NOT NULL,
          scanned_at TEXT NOT NULL,
          risk_score INTEGER NOT NULL,
          risk_level TEXT NOT NULL,
          subdomains_json TEXT NOT NULL,
          report_json TEXT NOT NULL
        )
      `);
      const legacyReport = makeReport({ domain: 'legacy.example' });
      legacyDb
        .query(
          `INSERT INTO scans (domain, scanned_at, risk_score, risk_level, subdomains_json, report_json)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(
          'legacy.example',
          legacyReport.scannedAt,
          legacyReport.riskScore,
          legacyReport.riskLevel,
          JSON.stringify(['old.legacy.example']),
          JSON.stringify(legacyReport)
        );
    } finally {
      legacyDb.close(false);
    }

    resetDbForTests(legacyPath);

    const prev = getPreviousSubdomains('legacy.example');
    expect(prev).toEqual({
      scannedAt: '2026-11-30T10:00:00.000Z',
      subdomains: ['old.legacy.example']
    });

    const loaded = getScanById(1);
    expect(loaded?.id).toBe(1);
    expect(loaded?.domain).toBe('legacy.example');

    const summaries = listRecentScans();
    expect(summaries).toHaveLength(1);
    expect(summaries[0].subdomainCount).toBe(1);
  });

  it('skips failed crt.sh scans in getPreviousSubdomains and returns null in computeSubdomainDiff', () => {
    resetDbForTests(':memory:');

    const scan1 = makeReport({
      scannedAt: '2026-11-28T10:00:00.000Z',
      crt: { subdomains: ['b.example.com', 'a.example.com'], total: 2 }
    });
    const prev1 = getPreviousSubdomains('example.com');
    expect(prev1).toBeNull();
    expect(computeSubdomainDiff(scan1.crt.subdomains, prev1, true)).toBeNull();
    saveScan(scan1, true);

    // Scan 2: crt.sh fails (crtOk = false) -> diff must be null and must not become baseline.
    const prev2 = getPreviousSubdomains('example.com');
    expect(prev2?.subdomains).toEqual(['b.example.com', 'a.example.com']);
    expect(computeSubdomainDiff([], prev2, false)).toBeNull();
    const scan2 = makeReport({
      scannedAt: '2026-11-29T10:00:00.000Z',
      crt: { subdomains: [], total: 0 },
      diff: null
    });
    saveScan(scan2, false);

    // Scan 3: crt.sh recovers -> diffs against Scan 1, skipping Scan 2.
    const prev3 = getPreviousSubdomains('example.com');
    expect(prev3?.scannedAt).toBe('2026-11-28T10:00:00.000Z');
    const diff3 = computeSubdomainDiff(
      ['c.example.com', 'a.example.com', 'c.example.com'],
      prev3,
      true
    );
    expect(diff3).toEqual({
      previousScanAt: '2026-11-28T10:00:00.000Z',
      added: ['c.example.com'],
      removed: ['b.example.com']
    });

    // If the first scan itself failed crt.sh, the next successful scan must still see null baseline.
    saveScan(makeReport({ domain: 'fresh.example', crt: { subdomains: [], total: 0 } }), false);
    expect(getPreviousSubdomains('fresh.example')).toBeNull();
  });
});

describe('db/history CRUD, clamping, and diffScans', () => {
  it('assigns id into report and stored report_json, and handles corrupt rows safely', () => {
    const dir = makeTempDir('sa-crud-');
    const dbPath = join(dir, 'crud.sqlite');
    resetDbForTests(dbPath);

    const report = makeReport();
    const id = saveScan(report);
    expect(id).toBe(1);
    expect(report.id).toBe(1);

    const loaded = getScanById(id);
    expect(loaded).not.toBeNull();
    expect(loaded?.id).toBe(1);
    expect(ScanReportSchema.safeParse(loaded).success).toBe(true);

    expect(getScanById(0)).toBeNull();
    expect(getScanById(-1)).toBeNull();
    expect(getScanById(1.5)).toBeNull();
    expect(getScanById(9999)).toBeNull();

    // Inject malformed report_json and non-array subdomains_json rows to verify defensive handling.
    const rawDb = new Database(dbPath);
    try {
      rawDb
        .query(
          `INSERT INTO scans (domain, scanned_at, risk_score, risk_level, subdomains_json, report_json, crt_ok)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run('bad.example', '2026-11-30T11:00:00.000Z', 10, 'low', '{bad-json', '{corrupt', 1);
      rawDb
        .query(
          `INSERT INTO scans (domain, scanned_at, risk_score, risk_level, subdomains_json, report_json, crt_ok)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run('obj.example', '2026-11-30T11:01:00.000Z', 20, 'low', '{"not":"array"}', '[]', 1);
    } finally {
      rawDb.close(false);
    }

    expect(getScanById(2)).toBeNull();
    expect(getScanById(3)).toBeNull();

    const list = listRecentScans(10);
    expect(list[0].subdomainCount).toBe(0);
    expect(list[1].subdomainCount).toBe(0);
    expect(list[2].subdomainCount).toBe(2);
    expect(HistoryListResponseSchema.safeParse({ scans: list }).success).toBe(true);
  });

  it('clamps listRecentScans limits between 1 and 100', () => {
    resetDbForTests(':memory:');

    for (let i = 1; i <= 105; i++) {
      saveScan(
        makeReport({
          domain: 'bulk.example',
          scannedAt: `2026-11-30T00:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}.000Z`
        })
      );
    }

    expect(listRecentScans(0)).toHaveLength(1);
    expect(listRecentScans(-10)).toHaveLength(1);
    expect(listRecentScans(Number.NaN)).toHaveLength(15);
    expect(listRecentScans(500)).toHaveLength(100);
    expect(listRecentScans(5).map((s) => s.id)).toEqual([105, 104, 103, 102, 101]);
  });

  it('computes forward, reverse, self, and empty-crtOk diffs and rejects invalid diffScans requests', () => {
    const dir = makeTempDir('sa-diff-');
    const dbPath = join(dir, 'diff.sqlite');
    resetDbForTests(dbPath);

    const id1 = saveScan(
      makeReport({
        domain: 'example.com',
        scannedAt: '2026-11-28T08:00:00.000Z',
        crt: { subdomains: ['b.example.com', 'a.example.com', 'a.example.com'], total: 3 }
      }),
      true
    );
    const id2 = saveScan(
      makeReport({
        domain: 'example.com',
        scannedAt: '2026-11-29T08:00:00.000Z',
        crt: { subdomains: ['c.example.com', 'a.example.com'], total: 2 }
      }),
      true
    );
    const idEmptyOk = saveScan(
      makeReport({
        domain: 'example.com',
        scannedAt: '2026-11-30T08:00:00.000Z',
        crt: { subdomains: [], total: 0 }
      }),
      true
    );
    const idCrtFailed = saveScan(
      makeReport({
        domain: 'example.com',
        scannedAt: '2026-11-30T09:00:00.000Z',
        crt: { subdomains: [], total: 0 }
      }),
      false
    );
    const idOtherDomain = saveScan(
      makeReport({
        domain: 'other.com',
        scannedAt: '2026-11-30T09:30:00.000Z',
        crt: { subdomains: ['www.other.com'], total: 1 }
      }),
      true
    );

    const forward = diffScans(id1, id2);
    expect(forward).toEqual({
      domain: 'example.com',
      fromId: id1,
      toId: id2,
      fromScannedAt: '2026-11-28T08:00:00.000Z',
      toScannedAt: '2026-11-29T08:00:00.000Z',
      added: ['c.example.com'],
      removed: ['b.example.com']
    });
    expect(DiffResponseSchema.safeParse(forward).success).toBe(true);

    const reverse = diffScans(id2, id1);
    expect(reverse.added).toEqual(['b.example.com']);
    expect(reverse.removed).toEqual(['c.example.com']);

    const selfDiff = diffScans(id1, id1);
    expect(selfDiff.added).toEqual([]);
    expect(selfDiff.removed).toEqual([]);

    // Valid empty crt_ok=1 scan diffs cleanly.
    const emptyDiff = diffScans(id2, idEmptyOk);
    expect(emptyDiff.added).toEqual([]);
    expect(emptyDiff.removed).toEqual(['a.example.com', 'c.example.com']);

    const expectDiffError = (fn: () => unknown, code: 'NOT_FOUND' | 'VALIDATION_ERROR', status: 404 | 400) => {
      try {
        fn();
        throw new Error('Expected HistoryDiffError');
      } catch (err) {
        expect(err).toBeInstanceOf(HistoryDiffError);
        expect((err as HistoryDiffError).code).toBe(code);
        expect((err as HistoryDiffError).status).toBe(status);
      }
    };

    expectDiffError(() => diffScans(0, id2), 'VALIDATION_ERROR', 400);
    expectDiffError(() => diffScans(id1, -1), 'VALIDATION_ERROR', 400);
    expectDiffError(() => diffScans(1.5, id2), 'VALIDATION_ERROR', 400);
    expectDiffError(() => diffScans(id1, 9999), 'NOT_FOUND', 404);
    expectDiffError(() => diffScans(9999, id2), 'NOT_FOUND', 404);
    expectDiffError(() => diffScans(id1, idOtherDomain), 'VALIDATION_ERROR', 400);
    expectDiffError(() => diffScans(id1, idCrtFailed), 'VALIDATION_ERROR', 400);
    expectDiffError(() => diffScans(idCrtFailed, id2), 'VALIDATION_ERROR', 400);
  });
});
