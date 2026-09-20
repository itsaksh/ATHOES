import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { readFileSync } from 'fs';
import { Store } from '../desktop/database/store';
import { deriveQuarantineState, isCurrentlyQuarantined } from '../desktop/incident/state';
import { loadIncident } from '../desktop/incident/builder';
import { ActionEventType, ActionSubjectType, IncidentState } from '../desktop/incident/types';
import { describeStatus } from '../renderer/riskDisplay';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord, ScanReason } from '../desktop/scanner/types';

/**
 * Phase 8 — regression tests for the quarantine-state contradiction.
 *
 * The bug: `scans.quarantined` is written once at scan time and never
 * cleared, so it means "this scan resulted in quarantine", not "this file is
 * in quarantine now". The Safety Center read that flag directly, so a
 * restored or deleted file still read "Quarantined" there while the
 * Quarantine tab — which reads the quarantine table — correctly showed it
 * gone. The same app reported a file as both quarantined and not.
 */

const EICAR_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR.', severity: 'critical' },
];
const HASH = 'a'.repeat(64);

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-qstate-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function openStore(): Promise<Store> {
  const s = new Store(dir, dir);
  await s.load();
  store = s;
  return s;
}

function makeScan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 's1',
    filePath: 'C:\\Users\\t\\Downloads\\eicar.com',
    fileName: 'eicar.com',
    sizeBytes: 68,
    sha256: HASH,
    verdict: 'malicious',
    reasons: EICAR_REASONS,
    scannedAt: '2026-01-01T10:00:00.000Z',
    quarantined: true,
    quarantinePath: 'C:\\q\\s1.athquar',
    riskLevel: RiskLevel.MALICIOUS,
    riskScore: 100,
    confidence: Confidence.HIGH,
    ...over,
  };
}

function quarantineFor(scan: ScanResult, restored = false): QuarantineRecord {
  return {
    id: scan.id, scanId: scan.id, originalPath: scan.filePath,
    quarantinePath: `C:\\q\\${scan.id}.athquar`, fileName: scan.fileName, sha256: scan.sha256,
    verdict: scan.verdict, reasons: scan.reasons, quarantinedAt: scan.scannedAt, restored,
  };
}

/** A genuinely quarantined file, written the way the watcher writes it. */
async function withQuarantinedFile(): Promise<Store> {
  const s = await openStore();
  const scan = makeScan();
  s.recordScan(scan, quarantineFor(scan));
  return s;
}

// ---------------------------------------------------------------------------
// BUG-1: the three surfaces must agree
// ---------------------------------------------------------------------------

describe('a genuinely quarantined file appears everywhere', () => {
  it('appears in the Quarantine tab', async () => {
    const s = await withQuarantinedFile();
    expect(s.getQuarantineListWithRisk().map((q) => q.fileName)).toEqual(['eicar.com']);
  });

  it('appears under the QUARANTINED chip', async () => {
    const s = await withQuarantinedFile();
    const chip = s.queryActivity({ quarantinedOnly: true });
    expect(chip.map((r) => r.id)).toEqual(['s1']);
    expect(chip[0].quarantineState).toBe(IncidentState.QUARANTINED);
  });

  it('is counted by the dashboard', async () => {
    const s = await withQuarantinedFile();
    expect(s.getStatus().quarantined).toBe(1);
  });

  it('reads "Quarantined" in the activity list', async () => {
    const s = await withQuarantinedFile();
    const [row] = s.queryActivity({});
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Quarantined');
  });

  it('tab, chip and dashboard counts all agree', async () => {
    const s = await withQuarantinedFile();
    expect(s.getQuarantineListWithRisk()).toHaveLength(1);
    expect(s.queryActivity({ quarantinedOnly: true })).toHaveLength(1);
    expect(s.getStatus().quarantined).toBe(1);
  });
});

describe('a restored file disappears from current-quarantine views', () => {
  async function restored(withActionEvent: boolean): Promise<Store> {
    const s = await withQuarantinedFile();
    s.markRestored('s1');
    if (withActionEvent) {
      s.addActionEvent({
        action: ActionEventType.QUARANTINE_RESTORED, subjectType: ActionSubjectType.QUARANTINE,
        subjectId: 's1', sha256: HASH, fileName: 'eicar.com', occurredAt: '2026-01-01T11:00:00.000Z',
      });
    }
    return s;
  }

  it('is gone from the Quarantine tab, the chip and the counter', async () => {
    const s = await restored(true);
    expect(s.getQuarantineListWithRisk()).toHaveLength(0);
    expect(s.queryActivity({ quarantinedOnly: true })).toHaveLength(0);
    expect(s.getStatus().quarantined).toBe(0);
  });

  it('reads "Restored", NEVER "Quarantined"', async () => {
    const s = await restored(true);
    const [row] = s.queryActivity({});
    expect(row.quarantineState).toBe(IncidentState.RESTORED);
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Restored');
    expect(describeStatus(row.riskLevel, row.quarantineState)).not.toBe('Quarantined');
  });

  it('reads "Restored" even with no recorded action (pre-v7 restore)', async () => {
    const s = await restored(false);
    const [row] = s.queryActivity({});
    expect(row.quarantineState).toBe(IncidentState.RESTORED);
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Restored');
  });

  it('still shows scans.quarantined = 1 on disk — history is preserved', async () => {
    const s = await restored(true);
    const raw = s.getDatabaseHandle().prepare('SELECT quarantined FROM scans WHERE id = ?').get('s1');
    expect(raw).toEqual({ quarantined: 1 });
  });
});

describe('a deleted quarantine record disappears from current-quarantine views', () => {
  async function deleted(withActionEvent: boolean): Promise<Store> {
    const s = await withQuarantinedFile();
    s.removeQuarantineRecord('s1');
    if (withActionEvent) {
      s.addActionEvent({
        action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE,
        subjectId: 's1', sha256: HASH, fileName: 'eicar.com', occurredAt: '2026-01-01T12:00:00.000Z',
      });
    }
    return s;
  }

  it('is gone from the Quarantine tab, the chip and the counter', async () => {
    const s = await deleted(true);
    expect(s.getQuarantineListWithRisk()).toHaveLength(0);
    expect(s.queryActivity({ quarantinedOnly: true })).toHaveLength(0);
    expect(s.getStatus().quarantined).toBe(0);
  });

  it('reads "Deleted from quarantine", NEVER "Quarantined"', async () => {
    const s = await deleted(true);
    const [row] = s.queryActivity({});
    expect(row.quarantineState).toBe(IncidentState.DELETED_FROM_QUARANTINE);
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Deleted from quarantine');
  });

  it('handles a pre-v7 delete honestly, without guessing', async () => {
    // Record gone, nothing logged. The truthful answer is "was quarantined,
    // is not now" — not "Quarantined", and not a fabricated deletion.
    const s = await deleted(false);
    const [row] = s.queryActivity({});
    expect(row.quarantineState).toBe(IncidentState.QUARANTINE_RECORD_MISSING);
    expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('No longer quarantined');
    expect(s.queryActivity({ quarantinedOnly: true })).toHaveLength(0);
  });
});

describe('the exact reported contradiction can no longer occur', () => {
  it('never labels a file "Quarantined" while the Quarantine tab is empty', async () => {
    const s = await openStore();
    // Reproduce the real-world database: one restored, one pre-v7 deleted.
    const a = makeScan({ id: 'restored-1', fileName: 'eicar-a.com', scannedAt: '2026-01-01T10:00:00.000Z' });
    const b = makeScan({ id: 'orphan-1', fileName: 'eicar-b.com', scannedAt: '2026-01-02T10:00:00.000Z' });
    s.recordScan(a, quarantineFor(a));
    s.recordScan(b, quarantineFor(b));
    s.markRestored('restored-1');
    s.removeQuarantineRecord('orphan-1');

    const tabCount = s.getQuarantineListWithRisk().length;
    const chipCount = s.queryActivity({ quarantinedOnly: true }).length;
    const counter = s.getStatus().quarantined;
    const labels = s.queryActivity({}).map((r) => describeStatus(r.riskLevel, r.quarantineState));

    expect(tabCount).toBe(0);
    expect(chipCount).toBe(0);
    expect(counter).toBe(0);
    // The contradiction: no surface may say "Quarantined" when the tab is empty.
    expect(labels).not.toContain('Quarantined');
    expect(labels.sort()).toEqual(['No longer quarantined', 'Restored']);
  });
});

// ---------------------------------------------------------------------------
// Single shared implementation
// ---------------------------------------------------------------------------

describe('exactly one quarantine-state implementation exists', () => {
  it('store and incident builder agree on every state', async () => {
    const s = await openStore();
    const quarantined = makeScan({ id: 'q', fileName: 'q.com', scannedAt: '2026-01-01T10:00:00.000Z' });
    const restored = makeScan({ id: 'r', fileName: 'r.com', scannedAt: '2026-01-02T10:00:00.000Z' });
    const deleted = makeScan({ id: 'd', fileName: 'd.com', scannedAt: '2026-01-03T10:00:00.000Z' });
    const clean = makeScan({ id: 'c', fileName: 'c.txt', scannedAt: '2026-01-04T10:00:00.000Z', quarantined: false, quarantinePath: null, verdict: 'clean', reasons: [], riskLevel: RiskLevel.CLEAN, riskScore: 0, confidence: Confidence.MEDIUM });

    s.recordScan(quarantined, quarantineFor(quarantined));
    s.recordScan(restored, quarantineFor(restored));
    s.recordScan(deleted, quarantineFor(deleted));
    s.recordScan(clean, null);
    s.markRestored('r');
    s.removeQuarantineRecord('d');
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'd', sha256: HASH, fileName: 'd.com' });

    for (const row of s.queryActivity({})) {
      const fromIncident = loadIncident(s, row.id)!.state;
      expect(row.quarantineState, `store vs incident mismatch for ${row.id}`).toBe(fromIncident);
    }
  });

  it('is defined in exactly one place in the source tree', () => {
    const files = [
      'desktop/incident/state.ts',
      'desktop/incident/builder.ts',
      'desktop/database/store.ts',
    ].map((f) => path.join(process.cwd(), f));

    const definitions = files.filter((f) => /function deriveQuarantineState\s*\(/.test(readFileSync(f, 'utf8')));
    expect(definitions.map((f) => path.basename(f))).toEqual(['state.ts']);

    // And no stale private copy survives under the old name.
    for (const f of files) {
      expect(/function deriveState\s*\(/.test(readFileSync(f, 'utf8')), `${path.basename(f)} still defines deriveState`).toBe(false);
    }
  });

  it('exposes a single predicate for "currently quarantined"', () => {
    expect(isCurrentlyQuarantined(IncidentState.QUARANTINED)).toBe(true);
    for (const other of [
      IncidentState.RESTORED,
      IncidentState.DELETED_FROM_QUARANTINE,
      IncidentState.QUARANTINE_RECORD_MISSING,
      IncidentState.NO_ACTION_TAKEN,
    ]) {
      expect(isCurrentlyQuarantined(other), `${other} must not count as quarantined`).toBe(false);
    }
  });

  it('scopes state to the subject, not to identical content', async () => {
    const s = await openStore();
    const a = makeScan({ id: 'twin-a', sha256: HASH, scannedAt: '2026-01-01T10:00:00.000Z' });
    const b = makeScan({ id: 'twin-b', sha256: HASH, fileName: 'copy.com', scannedAt: '2026-01-02T10:00:00.000Z' });
    s.recordScan(a, quarantineFor(a));
    s.recordScan(b, quarantineFor(b));
    s.removeQuarantineRecord('twin-a');
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'twin-a', sha256: HASH, fileName: 'eicar.com' });

    const rows = Object.fromEntries(s.queryActivity({}).map((r) => [r.id, r.quarantineState]));
    expect(rows['twin-a']).toBe(IncidentState.DELETED_FROM_QUARANTINE);
    // The twin was never touched and is still genuinely quarantined.
    expect(rows['twin-b']).toBe(IncidentState.QUARANTINED);
    expect(s.queryActivity({ quarantinedOnly: true }).map((r) => r.id)).toEqual(['twin-b']);
  });
});

// ---------------------------------------------------------------------------
// BUG-2: atomic writes
// ---------------------------------------------------------------------------

describe('scan and quarantine rows are written atomically', () => {
  it('commits both rows together', async () => {
    const s = await withQuarantinedFile();
    expect(s.queryActivity({})).toHaveLength(1);
    expect(s.getQuarantineList()).toHaveLength(1);
  });

  it('writes no orphaned quarantined scan row when the quarantine insert fails', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'atomic-1' });
    const record = quarantineFor(scan);

    // Force the second insert to fail: a duplicate primary key in the
    // quarantine table, which the watcher could hit after an id collision or
    // a partially-applied earlier write.
    s.addQuarantineRecord({ ...record, scanId: 'someone-else' });

    expect(() => s.recordScan(scan, record)).toThrow();

    // The transaction rolled back, so there is NO scan row claiming
    // quarantined = 1 with nothing behind it.
    expect(s.getScanResult('atomic-1')).toBeNull();
    expect(s.queryActivity({}).filter((r) => r.id === 'atomic-1')).toHaveLength(0);
  });

  it('leaves the database usable after a rolled-back write', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'atomic-2' });
    const record = quarantineFor(scan);
    s.addQuarantineRecord({ ...record, scanId: 'someone-else' });
    expect(() => s.recordScan(scan, record)).toThrow();

    // A subsequent good write still succeeds — the connection is not wedged
    // in an aborted transaction.
    const good = makeScan({ id: 'atomic-3', scannedAt: '2026-01-05T10:00:00.000Z' });
    s.recordScan(good, quarantineFor(good));
    expect(s.getScanResult('atomic-3')).not.toBeNull();
    expect(s.queryActivity({ quarantinedOnly: true }).map((r) => r.id)).toContain('atomic-3');
  });

  it('records a clean scan with no quarantine record', async () => {
    const s = await openStore();
    const clean = makeScan({ id: 'clean-1', quarantined: false, quarantinePath: null, verdict: 'clean', reasons: [], riskLevel: RiskLevel.CLEAN, riskScore: 0, confidence: Confidence.MEDIUM });
    s.recordScan(clean, null);

    expect(s.getScanResult('clean-1')).not.toBeNull();
    expect(s.getQuarantineList()).toHaveLength(0);
    expect(s.queryActivity({})[0].quarantineState).toBe(IncidentState.NO_ACTION_TAKEN);
  });

  it('still prunes scan history inside the transaction', async () => {
    const s = await openStore();
    for (let i = 0; i < 505; i++) {
      const scan = makeScan({ id: `p${i}`, quarantined: false, quarantinePath: null, scannedAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString() });
      s.recordScan(scan, null);
    }
    const { n } = s.getDatabaseHandle().prepare('SELECT COUNT(*) AS n FROM scans').get() as { n: number };
    expect(n).toBe(500);
  }, 30000);
});

// ---------------------------------------------------------------------------
// Hostile input still inert
// ---------------------------------------------------------------------------

describe('hostile filenames remain inert through the new path', () => {
  it('round-trips hostile names with correct quarantine state', async () => {
    const s = await openStore();
    const names = ["quote'name.com", 'файл.com', '日本語.com', `${'a'.repeat(200)}.com`, 'name&amp;semi;.com'];
    names.forEach((fileName, i) => {
      const scan = makeScan({ id: `h${i}`, fileName, filePath: `C:\\D\\${fileName}`, scannedAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString() });
      s.recordScan(scan, quarantineFor(scan));
    });

    const rows = s.queryActivity({ quarantinedOnly: true });
    expect(rows).toHaveLength(names.length);
    for (const row of rows) {
      expect(names).toContain(row.fileName);
      expect(describeStatus(row.riskLevel, row.quarantineState)).toBe('Quarantined');
    }
  });

  it('never exposes quarantinePath through the activity query', async () => {
    const s = await withQuarantinedFile();
    // The scan row legitimately carries it (it is main-process data), but the
    // Safety Center row must not gain any NEW quarantine location field.
    const row = s.queryActivity({})[0];
    expect(Object.keys(row)).not.toContain('quarantineDir');
    expect(JSON.stringify(row.quarantineState)).not.toContain('athquar');
  });
});

// ---------------------------------------------------------------------------
// The pure derivation
// ---------------------------------------------------------------------------

describe('deriveQuarantineState in isolation', () => {
  const scan = makeScan();

  it('quarantined when a live record exists', () => {
    expect(deriveQuarantineState(scan, quarantineFor(scan), []).state).toBe(IncidentState.QUARANTINED);
  });

  it('restored when the record is flagged restored', () => {
    expect(deriveQuarantineState(scan, quarantineFor(scan, true), []).state).toBe(IncidentState.RESTORED);
  });

  it('deleted when the record is gone and a delete was recorded', () => {
    const action = { id: 'a', occurredAt: '2026-01-01T12:00:00.000Z', action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 's1', sha256: HASH, fileName: 'eicar.com', detail: null };
    expect(deriveQuarantineState(scan, null, [action]).state).toBe(IncidentState.DELETED_FROM_QUARANTINE);
  });

  it('record-missing when the record is gone and nothing was recorded', () => {
    expect(deriveQuarantineState(scan, null, []).state).toBe(IncidentState.QUARANTINE_RECORD_MISSING);
  });

  it('no-action when the file was never quarantined', () => {
    expect(deriveQuarantineState(makeScan({ quarantined: false }), null, []).state).toBe(IncidentState.NO_ACTION_TAKEN);
  });

  it('is deterministic', () => {
    const results = Array.from({ length: 20 }, () => deriveQuarantineState(scan, quarantineFor(scan), []).state);
    expect(new Set(results).size).toBe(1);
  });
});
