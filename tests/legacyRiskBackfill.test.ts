import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { Store } from '../desktop/database/store';
import { assessRisk } from '../desktop/risk/engine';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import { describeStatus } from '../renderer/riskDisplay';
import type { ScanReason, Verdict } from '../desktop/scanner/types';

/**
 * Regression tests for the Phase 6 "Not assessed" mismatch.
 *
 * Scan history written before Phase 3 has NULL riskLevel/riskScore/confidence,
 * because migration v3 added those columns without back-filling. The legacy
 * dashboard renders `verdict` (populated) so those rows read "clean" there,
 * while the Safety Center renders `riskLevel` (null) so the SAME rows read
 * "Not assessed" — and clicking one opened a detail view that recomputed the
 * real level, disagreeing with the list it was opened from.
 *
 * The fix replays the existing Risk Engine over the evidence already stored on
 * the row. These tests pin both that it works and that it refuses to do so
 * when the replay would contradict the recorded verdict.
 */

const EICAR_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR standard antivirus test file.', severity: 'critical' },
  { code: 'executable-extension', message: 'File extension ".com" runs code directly when opened.', severity: 'warning' },
];

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-legacyrisk-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

/**
 * Inserts a row the way a pre-Phase-3 build did: verdict and reasons present,
 * the three risk columns absent. Written through raw SQL because the public
 * addScanResult API now always supplies them.
 */
function insertLegacyRow(
  db: DatabaseSync,
  opts: { id: string; fileName: string; verdict: Verdict; reasons: ScanReason[]; quarantined?: boolean; scannedAt?: string },
): void {
  db.prepare(
    `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)`,
  ).run(
    opts.id,
    `C:/Users/test/Downloads/${opts.fileName}`,
    opts.fileName,
    1234,
    'f'.repeat(64),
    opts.verdict,
    JSON.stringify(opts.reasons),
    opts.scannedAt ?? new Date().toISOString(),
    opts.quarantined ? 1 : 0,
  );
}

async function openStore(): Promise<Store> {
  const s = new Store(dir, dir);
  await s.load();
  store = s;
  return s;
}

describe('pre-Phase-3 rows in the Safety Center', () => {
  it('reproduces the reported mismatch inputs: risk columns really are NULL on disk', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'l1', fileName: 'notes.pdf', verdict: 'clean', reasons: [] });

    const raw = s.getDatabaseHandle().prepare('SELECT riskLevel, riskScore, confidence FROM scans WHERE id = ?').get('l1');
    expect(raw).toEqual({ riskLevel: null, riskScore: null, confidence: null });
  });

  it('shows a clean legacy file as CLEAN in the activity list, not "Not assessed"', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'l1', fileName: 'MODULE-1.pdf', verdict: 'clean', reasons: [] });

    const [row] = s.queryActivity({});
    expect(row.riskLevel).toBe(RiskLevel.CLEAN);
    expect(row.riskScore).toBe(0);
    expect(row.confidence).toBe(Confidence.MEDIUM);
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Safe');
  });

  it('shows a quarantined legacy EICAR row as MALICIOUS / Quarantined', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), {
      id: 'l2', fileName: 'athoes-eicar-real.com', verdict: 'malicious', reasons: EICAR_REASONS, quarantined: true,
    });

    const [row] = s.queryActivity({});
    expect(row.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(row.riskScore).toBe(120);
    expect(row.confidence).toBe(Confidence.HIGH);
    // scans.quarantined is 1, but no quarantine record was ever created for
    // this fixture — so the honest current state is that it is NOT in
    // quarantine. Before Phase 8 this incorrectly read "Quarantined".
    expect(row.quarantineState).toBe('quarantine-record-missing');
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('No longer quarantined');
  });

  it('makes the list agree with the detail view for the same record', async () => {
    // The sharpest form of the bug: the list said "Not assessed" while the
    // modal opened from that very row said MALICIOUS score 120.
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), {
      id: 'l3', fileName: 'eicar.com', verdict: 'malicious', reasons: EICAR_REASONS, quarantined: true,
    });

    const [listRow] = s.queryActivity({});
    const detailRow = s.getScanResult('l3')!;
    const detailRisk = assessRisk(detailRow.reasons, detailRow.fileName);

    expect(listRow.riskLevel).toBe(detailRisk.riskLevel);
    expect(listRow.riskScore).toBe(detailRisk.score);
    expect(listRow.confidence).toBe(detailRisk.confidence);
    expect(detailRow.riskLevel).toBe(detailRisk.riskLevel);
  });

  it('agrees with the legacy dashboard, which renders the stored verdict', async () => {
    const s = await openStore();
    const db = s.getDatabaseHandle();
    insertLegacyRow(db, { id: 'a', fileName: 'a.pdf', verdict: 'clean', reasons: [], scannedAt: '2026-01-01T00:00:03.000Z' });
    insertLegacyRow(db, { id: 'b', fileName: 'b.exe', verdict: 'suspicious', reasons: [{ code: 'executable-extension', message: 'runs code', severity: 'warning' }], scannedAt: '2026-01-01T00:00:02.000Z' });
    insertLegacyRow(db, { id: 'c', fileName: 'c.com', verdict: 'malicious', reasons: EICAR_REASONS, scannedAt: '2026-01-01T00:00:01.000Z' });

    // getRecentActivity feeds the pre-Phase-6 dashboard and is intentionally
    // untouched — it still returns the raw NULLs.
    const legacyView = s.getRecentActivity(10);
    expect(legacyView.every((r) => r.riskLevel === null)).toBe(true);

    // ...but the verdict each one displays must match what the Safety Center
    // now derives, so the two screens can never disagree about a file.
    const safetyView = s.queryActivity({});
    for (const row of safetyView) {
      const legacy = legacyView.find((l) => l.id === row.id)!;
      const expected =
        legacy.verdict === 'malicious' ? RiskLevel.MALICIOUS
        : legacy.verdict === 'suspicious' ? RiskLevel.SUSPICIOUS
        : RiskLevel.CLEAN;
      expect(row.riskLevel, `mismatch for ${row.fileName}`).toBe(expected);
    }
  });

  it('lets a derived legacy row be filtered and sorted like any other', async () => {
    const s = await openStore();
    const db = s.getDatabaseHandle();
    insertLegacyRow(db, { id: 'a', fileName: 'clean.pdf', verdict: 'clean', reasons: [], scannedAt: '2026-01-01T00:00:01.000Z' });
    insertLegacyRow(db, { id: 'b', fileName: 'bad.com', verdict: 'malicious', reasons: EICAR_REASONS, quarantined: true, scannedAt: '2026-01-01T00:00:02.000Z' });
    // The matching quarantine record, as the watcher would have written it.
    // Without it the row is not CURRENTLY quarantined and the chip correctly
    // excludes it — see the dedicated orphan test in quarantineState.test.ts.
    s.addQuarantineRecord({
      id: 'b', scanId: 'b', originalPath: 'C:/D/bad.com', quarantinePath: 'C:/q/b.athquar',
      fileName: 'bad.com', sha256: 'f'.repeat(64), verdict: 'malicious', reasons: EICAR_REASONS,
      quarantinedAt: '2026-01-01T00:00:02.000Z', restored: false,
    });

    // A derived MALICIOUS row must be reachable by the Malicious filter chip,
    // not vanish because the stored column is NULL.
    expect(s.queryActivity({ riskLevel: RiskLevel.MALICIOUS }).map((r) => r.id)).toEqual(['b']);
    expect(s.queryActivity({ riskLevel: RiskLevel.CLEAN }).map((r) => r.id)).toEqual(['a']);
    // ...and it must sort by its derived score, above the clean row.
    expect(s.queryActivity({ sort: 'risk' }).map((r) => r.id)).toEqual(['b', 'a']);
    expect(s.queryActivity({ quarantinedOnly: true }).map((r) => r.id)).toEqual(['b']);
  });
});

describe('the derivation refuses to be dishonest', () => {
  it('never overwrites a persisted assessment', async () => {
    const s = await openStore();
    s.addScanResult({
      id: 'p1', filePath: 'C:/x/persisted.exe', fileName: 'persisted.exe', sizeBytes: 1,
      sha256: 'a'.repeat(64), verdict: 'suspicious',
      // Evidence that would replay to MALICIOUS...
      reasons: EICAR_REASONS,
      scannedAt: new Date().toISOString(), quarantined: false, quarantinePath: null,
      // ...but a persisted assessment that says otherwise. Persisted wins.
      riskLevel: RiskLevel.SUSPICIOUS, riskScore: 42, confidence: Confidence.LOW,
    });

    const [row] = s.queryActivity({});
    expect(row.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(row.riskScore).toBe(42);
    expect(row.confidence).toBe(Confidence.LOW);
  });

  it('leaves a row unassessed rather than DOWNGRADING a recorded threat', async () => {
    // A malicious row whose evidence was lost would replay to CLEAN. Showing
    // "Safe" for something recorded as a threat is the one outcome worth
    // refusing outright.
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'broken', fileName: 'truncated.com', verdict: 'malicious', reasons: [] });

    const [row] = s.queryActivity({});
    expect(row.riskLevel).toBeNull();
    expect(row.riskScore).toBeNull();
    expect(row.confidence).toBeNull();
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Not assessed');
  });

  it('leaves a row unassessed rather than UPGRADING past its recorded verdict', async () => {
    // The mirror case: a row recorded clean whose evidence now replays to
    // malicious. Still a contradiction, so still not trusted.
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'weird', fileName: 'odd.txt', verdict: 'clean', reasons: EICAR_REASONS });

    const [row] = s.queryActivity({});
    expect(row.riskLevel).toBeNull();
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Not assessed');
  });

  it('writes nothing back to the database — derivation is read-only', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'l1', fileName: 'notes.pdf', verdict: 'clean', reasons: [] });

    s.queryActivity({});
    s.getScanResult('l1');
    s.queryActivity({ sort: 'risk' });

    const raw = s.getDatabaseHandle().prepare('SELECT riskLevel, riskScore, confidence FROM scans WHERE id = ?').get('l1');
    expect(raw).toEqual({ riskLevel: null, riskScore: null, confidence: null });
  });

  it('is deterministic — repeated reads give the same derived values', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'l1', fileName: 'eicar.com', verdict: 'malicious', reasons: EICAR_REASONS });

    const seen = new Set<string>();
    for (let i = 0; i < 10; i++) {
      const [row] = s.queryActivity({});
      seen.add(`${row.riskLevel}:${row.riskScore}:${row.confidence}`);
    }
    expect(seen.size).toBe(1);
    expect([...seen][0]).toBe('MALICIOUS:120:HIGH');
  });

  it('uses the Risk Engine itself, matching assessRisk exactly', async () => {
    const s = await openStore();
    insertLegacyRow(s.getDatabaseHandle(), { id: 'l1', fileName: 'eicar.com', verdict: 'malicious', reasons: EICAR_REASONS });

    const [row] = s.queryActivity({});
    const engine = assessRisk(EICAR_REASONS, 'eicar.com');

    // No second scoring system: the numbers come from the one engine.
    expect(row.riskLevel).toBe(engine.riskLevel);
    expect(row.riskScore).toBe(engine.score);
    expect(row.confidence).toBe(engine.confidence);
  });
});
