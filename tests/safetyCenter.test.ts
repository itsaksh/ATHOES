import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { Store } from '../desktop/database/store';
import { assessRisk } from '../desktop/risk/engine';
import { Confidence, RiskLevel } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord } from '../desktop/scanner/types';

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-safety-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

function makeScan(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 'scan-1',
    filePath: path.join(dir, 'sample.exe'),
    fileName: 'sample.exe',
    sizeBytes: 42,
    sha256: 'a'.repeat(64),
    verdict: 'clean',
    reasons: [],
    scannedAt: '2026-01-01T00:00:00.000Z',
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    ...overrides,
  };
}

async function seededStore(): Promise<Store> {
  const s = new Store(dir, dir);
  await s.load();
  store = s;

  s.addScanResult(
    makeScan({
      id: 'clean-1',
      fileName: 'readme.txt',
      sha256: 'c'.repeat(64),
      scannedAt: '2026-01-01T00:00:00.000Z',
      verdict: 'clean',
      riskLevel: RiskLevel.CLEAN,
      riskScore: 0,
      confidence: Confidence.MEDIUM,
      reasons: [],
    }),
  );
  s.addScanResult(
    makeScan({
      id: 'suspicious-1',
      fileName: 'invoice.exe',
      sha256: 'd'.repeat(64),
      scannedAt: '2026-01-02T00:00:00.000Z',
      verdict: 'suspicious',
      riskLevel: RiskLevel.SUSPICIOUS,
      riskScore: 20,
      confidence: Confidence.LOW,
      reasons: [{ code: 'executable-extension', message: 'runs code directly', severity: 'warning' }],
    }),
  );
  s.addScanResult(
    makeScan({
      id: 'malicious-1',
      fileName: 'eicar.com',
      sha256: 'e'.repeat(64),
      scannedAt: '2026-01-03T00:00:00.000Z',
      verdict: 'malicious',
      riskLevel: RiskLevel.MALICIOUS,
      riskScore: 100,
      confidence: Confidence.HIGH,
      quarantined: true,
      quarantinePath: path.join(dir, 'quarantine', 'malicious-1.athquar'),
      reasons: [{ code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR.', severity: 'critical' }],
    }),
  );
  // The watcher always writes the quarantine record alongside the scan, in
  // one transaction. Without it this fixture would describe a state the app
  // never produces — a scan flagged quarantined with nothing in quarantine.
  s.addQuarantineRecord({
    id: 'malicious-1',
    scanId: 'malicious-1',
    originalPath: path.join(dir, 'eicar.com'),
    quarantinePath: path.join(dir, 'quarantine', 'malicious-1.athquar'),
    fileName: 'eicar.com',
    sha256: 'e'.repeat(64),
    verdict: 'malicious',
    reasons: [{ code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR.', severity: 'critical' }],
    quarantinedAt: '2026-01-03T00:00:00.000Z',
    restored: false,
  });

  return s;
}

describe('Store.getScanResult', () => {
  it('finds a scan by id', async () => {
    const s = await seededStore();
    const found = s.getScanResult('suspicious-1');
    expect(found?.fileName).toBe('invoice.exe');
  });

  it('returns null for an unknown id', async () => {
    const s = await seededStore();
    expect(s.getScanResult('does-not-exist')).toBeNull();
  });
});

describe('Store.queryActivity', () => {
  it('returns everything when no filter is given, newest first', async () => {
    const s = await seededStore();
    const all = s.queryActivity();
    expect(all.map((a) => a.id)).toEqual(['malicious-1', 'suspicious-1', 'clean-1']);
  });

  it('filters by exact risk level', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ riskLevel: RiskLevel.CLEAN }).map((a) => a.id)).toEqual(['clean-1']);
    expect(s.queryActivity({ riskLevel: RiskLevel.SUSPICIOUS }).map((a) => a.id)).toEqual(['suspicious-1']);
    expect(s.queryActivity({ riskLevel: RiskLevel.MALICIOUS }).map((a) => a.id)).toEqual(['malicious-1']);
    expect(s.queryActivity({ riskLevel: RiskLevel.HIGH_RISK })).toEqual([]);
  });

  it('filters to items that are CURRENTLY quarantined', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ quarantinedOnly: true }).map((a) => a.id)).toEqual(['malicious-1']);
    expect(s.queryActivity({ quarantinedOnly: true })[0].quarantineState).toBe('quarantined');
  });

  it('searches by filename substring, case-insensitively', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ search: 'INVOICE' }).map((a) => a.id)).toEqual(['suspicious-1']);
  });

  it('searches by sha256 substring', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ search: 'eee' }).map((a) => a.id)).toEqual(['malicious-1']);
  });

  it('returns no results for a search that matches nothing', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ search: 'nonexistent-file-xyz' })).toEqual([]);
  });

  it('sorts oldest first', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ sort: 'oldest' }).map((a) => a.id)).toEqual(['clean-1', 'suspicious-1', 'malicious-1']);
  });

  it('sorts by risk score descending', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ sort: 'risk' }).map((a) => a.id)).toEqual(['malicious-1', 'suspicious-1', 'clean-1']);
  });

  it('respects the limit', async () => {
    const s = await seededStore();
    expect(s.queryActivity({ limit: 1 })).toHaveLength(1);
  });
});

describe('Store.getQuarantineListWithRisk', () => {
  it('attaches a full risk breakdown recomputed from the persisted reasons', async () => {
    const s = new Store(dir, dir);
    await s.load();
    store = s;

    const record: QuarantineRecord = {
      id: 'q-1',
      scanId: 'malicious-1',
      originalPath: path.join(dir, 'eicar.com'),
      quarantinePath: path.join(dir, 'quarantine', 'q-1.athquar'),
      fileName: 'eicar.com',
      sha256: 'e'.repeat(64),
      verdict: 'malicious',
      reasons: [{ code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR.', severity: 'critical' }],
      quarantinedAt: '2026-01-03T00:00:00.000Z',
      restored: false,
    };
    s.addQuarantineRecord(record);

    const [withRisk] = s.getQuarantineListWithRisk();
    expect(withRisk.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(withRisk.risk.score).toBeGreaterThanOrEqual(100);
    expect(withRisk.risk.confidence).toBe(Confidence.HIGH);
    expect(withRisk.risk.evidence[0].message).toContain('EICAR');
  });

  it('does not mutate or duplicate the underlying quarantine table', async () => {
    const s = new Store(dir, dir);
    await s.load();
    store = s;
    s.addQuarantineRecord({
      id: 'q-2',
      scanId: 'x',
      originalPath: path.join(dir, 'x.exe'),
      quarantinePath: path.join(dir, 'quarantine', 'q-2.athquar'),
      fileName: 'x.exe',
      sha256: 'f'.repeat(64),
      verdict: 'malicious',
      reasons: [],
      quarantinedAt: '2026-01-04T00:00:00.000Z',
      restored: false,
    });

    expect(s.getQuarantineList()).toHaveLength(1);
    expect(s.getQuarantineListWithRisk()).toHaveLength(1);
    // The plain list stays a plain QuarantineRecord — no `risk` field leaks in.
    expect((s.getQuarantineList()[0] as unknown as { risk?: unknown }).risk).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// The Safety Center's risk-detail view recomputes evidence on demand rather
// than persisting it. This is the regression test that guarantees the
// recomputed breakdown never contradicts what was actually stored at scan
// time — the invariant the whole "no second scoring system" design rests on.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// desktop/ipc/safetyHandlers.ts wires these two lookups verbatim behind
// `athoes:get-scan-detail` / `athoes:get-quarantine-detail`. Electron's
// ipcMain isn't practical to exercise outside the Electron runtime, so this
// pins the composition the handlers actually perform.
// ---------------------------------------------------------------------------

describe('scan/quarantine detail composition (what the IPC handlers return)', () => {
  it('get-scan-detail: pairs a found scan with its recomputed risk breakdown', async () => {
    const s = await seededStore();
    const scan = s.getScanResult('malicious-1');
    expect(scan).not.toBeNull();
    const detail = scan ? { scan, risk: assessRisk(scan.reasons, scan.fileName) } : null;

    expect(detail?.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(detail?.risk.evidence).toHaveLength(1);
  });

  it('get-scan-detail: returns null for an id that does not exist, never throws', async () => {
    const s = await seededStore();
    const scan = s.getScanResult('missing');
    expect(scan).toBeNull();
  });

  it('get-quarantine-detail: pairs a quarantine record with its recomputed risk breakdown', async () => {
    const s = new Store(dir, dir);
    await s.load();
    store = s;
    s.addQuarantineRecord({
      id: 'qd-1',
      scanId: 'qd-1',
      originalPath: path.join(dir, 'bad.exe'),
      quarantinePath: path.join(dir, 'quarantine', 'qd-1.athquar'),
      fileName: 'bad.exe',
      sha256: 'b'.repeat(64),
      verdict: 'malicious',
      reasons: [{ code: 'known-malicious-hash', message: 'File hash matches a known threat: test.', severity: 'critical' }],
      quarantinedAt: '2026-01-05T00:00:00.000Z',
      restored: false,
    });

    const record = s.getQuarantineRecord('qd-1');
    expect(record).not.toBeNull();
    const detail = record ? { record, risk: assessRisk(record.reasons, record.fileName) } : null;
    expect(detail?.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
  });
});

describe('risk-detail recomputation matches the persisted assessment', () => {
  it('reproduces the same riskLevel, score and confidence for a range of scans', async () => {
    const s = await seededStore();
    for (const scan of s.queryActivity({ limit: 100 })) {
      const recomputed = assessRisk(scan.reasons, scan.fileName);
      expect(recomputed.riskLevel).toBe(scan.riskLevel);
      expect(recomputed.score).toBe(scan.riskScore);
      expect(recomputed.confidence).toBe(scan.confidence);
    }
  });
});
