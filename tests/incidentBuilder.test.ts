import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtemp, rm, mkdir, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import * as fs from 'fs';
import { DatabaseSync } from 'node:sqlite';
import { Store } from '../desktop/database/store';
import { buildFileIncident, listIncidents, loadIncident } from '../desktop/incident/builder';
import {
  ActionEventType,
  ActionSubjectType,
  IncidentObjectType,
  IncidentState,
  INCIDENT_LIMITS,
  RelationshipType,
  TimelineEventKind,
} from '../desktop/incident/types';
import { assessRisk } from '../desktop/risk/engine';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, ScanReason, Verdict } from '../desktop/scanner/types';

const EICAR_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat: EICAR standard antivirus test file.', severity: 'critical' },
  { code: 'executable-extension', message: 'File extension ".com" runs code directly when opened.', severity: 'warning' },
];
const EXE_REASON: ScanReason[] = [{ code: 'executable-extension', message: 'runs code directly', severity: 'warning' }];
const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-incident-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  vi.restoreAllMocks();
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
    filePath: 'C:\\Users\\t\\Downloads\\file.txt',
    fileName: 'file.txt',
    sizeBytes: 10,
    sha256: HASH_A,
    verdict: 'clean',
    reasons: [],
    scannedAt: '2026-01-01T10:00:00.000Z',
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    ...over,
  };
}

function addQuarantine(s: Store, scan: ScanResult, restored = false) {
  s.addQuarantineRecord({
    id: scan.id, scanId: scan.id, originalPath: scan.filePath, quarantinePath: `C:\\q\\${scan.id}.athquar`,
    fileName: scan.fileName, sha256: scan.sha256, verdict: scan.verdict, reasons: scan.reasons,
    quarantinedAt: scan.scannedAt, restored,
  });
}

function insertLegacyScan(db: DatabaseSync, o: { id: string; fileName: string; verdict: Verdict; reasons: ScanReason[]; quarantined?: boolean }) {
  db.prepare(
    `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)`,
  ).run(o.id, `C:/D/${o.fileName}`, o.fileName, 1, HASH_A, o.verdict, JSON.stringify(o.reasons), '2026-01-01T10:00:00.000Z', o.quarantined ? 1 : 0);
}

// ---------------------------------------------------------------------------
// Basic incidents
// ---------------------------------------------------------------------------

describe('incident construction', () => {
  it('builds a malicious file incident with evidence from the Risk Engine', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'm1', fileName: 'eicar.com', verdict: 'malicious', reasons: EICAR_REASONS, quarantined: true, riskLevel: RiskLevel.MALICIOUS, riskScore: 120, confidence: Confidence.HIGH });
    s.addScanResult(scan);
    addQuarantine(s, scan);

    const incident = loadIncident(s, 'm1')!;
    const engine = assessRisk(EICAR_REASONS, 'eicar.com');

    expect(incident.objectType).toBe(IncidentObjectType.FILE);
    expect(incident.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(incident.riskScore).toBe(120);
    // Risk comes from the one engine — never recomputed differently.
    expect(incident.evidence.map((e) => e.id)).toEqual(engine.evidence.filter((e) => e.counted).map((e) => e.id));
    expect(incident.state).toBe(IncidentState.QUARANTINED);
  });

  it('builds a clean file incident without threat framing', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'c1' }));
    const incident = loadIncident(s, 'c1')!;
    expect(incident.riskLevel).toBe(RiskLevel.CLEAN);
    expect(incident.evidence).toHaveLength(0);
    expect(incident.state).toBe(IncidentState.NO_ACTION_TAKEN);
    expect(incident.stateDescription).toBe('Left in place. No action was taken.');
  });

  it('builds a suspicious file incident that was not quarantined', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'sus1', fileName: 'tool.exe', verdict: 'suspicious', reasons: EXE_REASON, riskLevel: RiskLevel.SUSPICIOUS, riskScore: 20, confidence: Confidence.LOW }));
    const incident = loadIncident(s, 'sus1')!;
    expect(incident.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(incident.state).toBe(IncidentState.NO_ACTION_TAKEN);
    expect(incident.evidence).toHaveLength(1);
  });

  it('returns null for an unknown id', async () => {
    const s = await openStore();
    expect(loadIncident(s, 'does-not-exist')).toBeNull();
  });

  it('never exposes quarantinePath to the caller', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'q1', quarantined: true, quarantinePath: 'C:\\q\\SECRET.athquar' });
    s.addScanResult(scan);
    addQuarantine(s, scan);

    const serialized = JSON.stringify(loadIncident(s, 'q1'));
    expect(serialized).not.toContain('SECRET');
    expect(serialized).not.toContain('athquar');
  });
});

// ---------------------------------------------------------------------------
// Lifecycle state — the delete correctness fix
// ---------------------------------------------------------------------------

describe('lifecycle state', () => {
  it('reports a quarantined file as quarantined', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'q1', quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan);
    expect(loadIncident(s, 'q1')!.state).toBe(IncidentState.QUARANTINED);
  });

  it('reports a restored file as restored, with a timestamped timeline entry', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'r1', quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan);
    s.markRestored('r1');
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED, subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'r1', sha256: scan.sha256, fileName: scan.fileName, occurredAt: '2026-01-01T11:00:00.000Z',
    });

    const incident = loadIncident(s, 'r1')!;
    expect(incident.state).toBe(IncidentState.RESTORED);
    const restoreEvent = incident.timeline.find((t) => t.kind === TimelineEventKind.RESTORED)!;
    expect(restoreEvent.occurredAt).toBe('2026-01-01T11:00:00.000Z');
    expect(restoreEvent.recorded).toBe(true);
  });

  it('reports a restore with no recorded action honestly, without inventing a time', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'r2', quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan, true); // restored before the action log existed

    const incident = loadIncident(s, 'r2')!;
    expect(incident.state).toBe(IncidentState.RESTORED);
    expect(incident.stateDescription).toContain('No recorded action');
    expect(incident.timeline.some((t) => t.kind === TimelineEventKind.RESTORED)).toBe(false);
  });

  it('DOES NOT claim a deleted item is still quarantined', async () => {
    // The Phase 6 correctness bug: after a permanent delete the quarantine
    // row is gone but scans.quarantined stays 1.
    const s = await openStore();
    const scan = makeScan({ id: 'd1', quarantined: true, quarantinePath: 'C:\\q\\d1.athquar' });
    s.addScanResult(scan);
    addQuarantine(s, scan);
    s.removeQuarantineRecord('d1');
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'd1', sha256: scan.sha256, fileName: scan.fileName, occurredAt: '2026-01-01T12:00:00.000Z',
    });

    const incident = loadIncident(s, 'd1')!;
    expect(incident.state).toBe(IncidentState.DELETED_FROM_QUARANTINE);
    expect(incident.state).not.toBe(IncidentState.QUARANTINED);
    expect(incident.stateDescription).toContain('no longer in quarantine');
    const del = incident.timeline.find((t) => t.kind === TimelineEventKind.DELETED)!;
    expect(del.occurredAt).toBe('2026-01-01T12:00:00.000Z');
  });

  it('reports a pre-v6 delete as a missing record rather than guessing', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'd2', quarantined: true });
    s.addScanResult(scan);
    // Quarantine row never existed / already gone, and nothing was logged.
    const incident = loadIncident(s, 'd2')!;
    expect(incident.state).toBe(IncidentState.QUARANTINE_RECORD_MISSING);
    expect(incident.stateDescription).toContain('not currently in quarantine');
    expect(incident.hasMissingRecords).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Timeline
// ---------------------------------------------------------------------------

describe('timeline', () => {
  it('orders deterministically across repeated builds', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 't1', quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan);
    s.addActionEvent({ action: ActionEventType.QUARANTINE_RESTORED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 't1', occurredAt: '2026-01-01T11:00:00.000Z' });
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 't1', occurredAt: '2026-01-01T12:00:00.000Z' });

    const runs = Array.from({ length: 10 }, () => loadIncident(s, 't1')!.timeline.map((t) => `${t.occurredAt}|${t.kind}|${t.id}`).join('~'));
    expect(new Set(runs).size).toBe(1);
    expect(loadIncident(s, 't1')!.timeline.map((t) => t.kind)).toEqual([
      TimelineEventKind.SCAN_COMPLETED,
      TimelineEventKind.QUARANTINED,
      TimelineEventKind.RESTORED,
      TimelineEventKind.DELETED,
    ]);
  });

  it('breaks ties by kind when timestamps are identical', () => {
    const scan = makeScan({ id: 'x', quarantined: true, scannedAt: '2026-01-01T10:00:00.000Z' });
    const incident = buildFileIncident({
      scan,
      quarantine: { id: 'x', scanId: 'x', originalPath: scan.filePath, quarantinePath: 'q', fileName: scan.fileName, sha256: scan.sha256, verdict: scan.verdict, reasons: [], quarantinedAt: '2026-01-01T10:00:00.000Z', restored: false },
      actions: [{ id: 'a', occurredAt: '2026-01-01T10:00:00.000Z', action: ActionEventType.MANUAL_SCAN_REQUESTED, subjectType: ActionSubjectType.SCAN, subjectId: 'x', sha256: null, fileName: null, detail: null }],
      candidateScans: [], candidateWebEvents: [],
    });
    expect(incident.timeline.map((t) => t.kind)).toEqual([
      TimelineEventKind.MANUAL_SCAN_REQUESTED,
      TimelineEventKind.SCAN_COMPLETED,
      TimelineEventKind.QUARANTINED,
    ]);
  });

  it('does not duplicate events', async () => {
    const s = await openStore();
    const scan = makeScan({ id: 'dup1', quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan);
    const ids = loadIncident(s, 'dup1')!.timeline.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

// ---------------------------------------------------------------------------
// Relationships through the real store
// ---------------------------------------------------------------------------

describe('relationships in a built incident', () => {
  it('links repeated scans of the same content', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'h1', sha256: HASH_A, scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addScanResult(makeScan({ id: 'h2', sha256: HASH_A, fileName: 'copy.txt', filePath: 'C:\\other\\copy.txt', scannedAt: '2026-01-02T10:00:00.000Z' }));

    const rel = loadIncident(s, 'h1')!.related.find((r) => r.relatedId === 'h2')!;
    expect(rel.relationship).toBe(RelationshipType.SAME_SHA256);
  });

  it('does not relate an unrelated web event to a file incident', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'f1', scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addWebEvent({ id: 'w1', occurredAt: '2026-01-01T10:00:05.000Z', hostname: 'evil.example', scheme: 'https:', riskLevel: RiskLevel.MALICIOUS, riskScore: 100, confidence: Confidence.HIGH, action: 'block', intelMatched: true, reasons: [] });

    const incident = loadIncident(s, 'f1')!;
    // Phase 7 scope decision: no web↔file correlation exists in ATHOES data.
    expect(incident.related.every((r) => r.relatedType !== 'web-event')).toBe(true);
    // It may appear only as temporal context, which asserts no connection.
    const ctx = incident.temporalContext.find((c) => c.relatedId === 'w1');
    expect(ctx).toBeDefined();
    expect('relationship' in (ctx as object)).toBe(false);
  });

  it('caps related events and temporal context', async () => {
    const s = await openStore();
    const base = Date.UTC(2026, 0, 1, 10, 0, 0);
    s.addScanResult(makeScan({ id: 'main', sha256: HASH_A, scannedAt: new Date(base).toISOString() }));
    for (let i = 0; i < 120; i++) {
      s.addScanResult(makeScan({ id: `r${i}`, sha256: HASH_A, fileName: `c${i}.txt`, scannedAt: new Date(base + (i + 1) * 1000).toISOString() }));
    }
    const incident = loadIncident(s, 'main')!;
    expect(incident.related.length).toBeLessThanOrEqual(INCIDENT_LIMITS.related);
    expect(incident.temporalContext.length).toBeLessThanOrEqual(INCIDENT_LIMITS.temporalContext);
  }, 20000);
});

// ---------------------------------------------------------------------------
// Legacy rows
// ---------------------------------------------------------------------------

describe('legacy NULL-risk rows', () => {
  it('investigates a legacy row using the Phase 6 derivation', async () => {
    const s = await openStore();
    insertLegacyScan(s.getDatabaseHandle(), { id: 'l1', fileName: 'eicar.com', verdict: 'malicious', reasons: EICAR_REASONS, quarantined: true });

    const incident = loadIncident(s, 'l1')!;
    expect(incident.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(incident.riskScore).toBe(120);
    expect(incident.confidence).toBe(Confidence.HIGH);
  });

  it('leaves a contradictory legacy row unassessed', async () => {
    const s = await openStore();
    // Recorded malicious, but evidence replays to CLEAN — must not downgrade.
    insertLegacyScan(s.getDatabaseHandle(), { id: 'l2', fileName: 'truncated.com', verdict: 'malicious', reasons: [] });

    const incident = loadIncident(s, 'l2')!;
    expect(incident.riskLevel).toBeNull();
    expect(incident.riskScore).toBeNull();
  });

  it('never overwrites a persisted assessment', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'p1', reasons: EICAR_REASONS, verdict: 'suspicious', riskLevel: RiskLevel.SUSPICIOUS, riskScore: 42, confidence: Confidence.LOW }));
    const incident = loadIncident(s, 'p1')!;
    expect(incident.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(incident.riskScore).toBe(42);
  });
});

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

describe('incident listing', () => {
  it('lists file and web incidents newest first', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'f1', scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addWebEvent({ id: 'w1', occurredAt: '2026-01-02T10:00:00.000Z', hostname: 'evil.example', scheme: 'https:', riskLevel: RiskLevel.MALICIOUS, riskScore: 100, confidence: Confidence.HIGH, action: 'block', intelMatched: true, reasons: [] });

    expect(listIncidents(s, {}).map((i) => i.id)).toEqual(['w1', 'f1']);
  });

  it('filters by type and by risk level', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'f1' }));
    s.addWebEvent({ id: 'w1', occurredAt: '2026-01-02T10:00:00.000Z', hostname: 'evil.example', scheme: 'https:', riskLevel: RiskLevel.MALICIOUS, riskScore: 100, confidence: Confidence.HIGH, action: 'block', intelMatched: true, reasons: [] });

    expect(listIncidents(s, { type: IncidentObjectType.FILE }).map((i) => i.id)).toEqual(['f1']);
    expect(listIncidents(s, { type: IncidentObjectType.WEB }).map((i) => i.id)).toEqual(['w1']);
    expect(listIncidents(s, { riskLevel: RiskLevel.MALICIOUS }).map((i) => i.id)).toEqual(['w1']);
  });

  it('clamps the limit', async () => {
    const s = await openStore();
    for (let i = 0; i < 10; i++) s.addScanResult(makeScan({ id: `s${i}`, scannedAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString() }));
    expect(listIncidents(s, { limit: 3 })).toHaveLength(3);
    expect(listIncidents(s, { limit: -5 })).toHaveLength(1);
    expect(listIncidents(s, { limit: 99999 }).length).toBeLessThanOrEqual(INCIDENT_LIMITS.listMax);
  });

  it('returns an empty list for an empty database', async () => {
    const s = await openStore();
    expect(listIncidents(s, {})).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

describe('security boundaries', () => {
  it('the incident modules CANNOT perform filesystem access — no fs import exists', () => {
    // A runtime spy would only prove no call happened for one input, and
    // node:fs exports cannot be spied on under ESM anyway. Proving the
    // modules never import a filesystem API is the stronger claim: they
    // cannot touch the disk for ANY input.
    const modules = ['types.ts', 'relationships.ts', 'builder.ts'].map((f) =>
      path.join(process.cwd(), 'desktop', 'incident', f),
    );
    const fsImport = /(?:from\s+['"](?:node:)?fs(?:\/promises)?['"])|(?:require\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\))/;
    const escapeHatch = /child_process|execSync|spawn\(|\bfetch\(/;

    for (const file of modules) {
      const src = fs.readFileSync(file, 'utf8');
      expect(fsImport.test(src), `${path.basename(file)} must not import fs`).toBe(false);
      expect(escapeHatch.test(src), `${path.basename(file)} must not shell out or fetch`).toBe(false);
    }
  });

  it('carries a traversal-shaped path through as inert display text', async () => {
    const s = await openStore();
    const hostile = 'C:\\Users\\t\\Downloads\\..\\..\\..\\Windows\\System32\\evil.exe';
    const scan = makeScan({ id: 'fs1', filePath: hostile, quarantined: true });
    s.addScanResult(scan);
    addQuarantine(s, scan);

    const incident = loadIncident(s, 'fs1')!;
    // Returned exactly as stored: not resolved, not normalized, not opened.
    expect(incident.primary.filePath).toBe(hostile);
    expect(incident.primary.filePath).toContain('..');
  });

  it('performs ZERO database writes while building an incident', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'w1' }));
    const db = s.getDatabaseHandle();
    const before = (db.prepare('PRAGMA data_version').get() as { data_version: number }).data_version;
    const counts = () => ({
      scans: (db.prepare('SELECT COUNT(*) n FROM scans').get() as { n: number }).n,
      actions: (db.prepare('SELECT COUNT(*) n FROM action_events').get() as { n: number }).n,
      quarantine: (db.prepare('SELECT COUNT(*) n FROM quarantine').get() as { n: number }).n,
    });
    const countsBefore = counts();

    loadIncident(s, 'w1');
    listIncidents(s, {});

    expect(counts()).toEqual(countsBefore);
    expect((db.prepare('PRAGMA data_version').get() as { data_version: number }).data_version).toBe(before);
  });

  it('rejects hostile ids without throwing and without matching', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'safe1' }));

    const hostile = [
      '', '   ', '../../etc/passwd', '..\\..\\Windows\\System32',
      "' OR 1=1 --", "'; DROP TABLE scans; --", '%', '_', '\\0',
      'a'.repeat(5000), null, undefined, 42, {}, [],
    ];
    for (const id of hostile) {
      expect(() => loadIncident(s, id as unknown)).not.toThrow();
      expect(loadIncident(s, id as unknown), `id ${JSON.stringify(id)} must not match`).toBeNull();
    }
    // The table survived the injection attempts.
    expect(s.queryActivity({})).toHaveLength(1);
  });

  it('handles hostile filenames as inert data', async () => {
    const s = await openStore();
    const names = ['<script>alert(1)</script>.txt', "quote'name.txt", 'файл.txt', '日本語.txt', `${'a'.repeat(200)}.txt`];
    let i = 0;
    for (const fileName of names) {
      s.addScanResult(makeScan({ id: `h${i}`, fileName, filePath: `C:\\D\\${fileName}`, scannedAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString() }));
      i++;
    }
    for (let j = 0; j < names.length; j++) {
      const incident = loadIncident(s, `h${j}`)!;
      expect(incident.primary.title).toBe(names[j]);
    }
  });

  it('search terms are escaped, not interpreted', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'p1', fileName: '100%-real.txt', scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addScanResult(makeScan({ id: 'p2', fileName: 'ordinary.txt', scannedAt: '2026-01-01T10:00:01.000Z' }));
    expect(listIncidents(s, { search: '%' }).map((i) => i.id)).toEqual(['p1']);
  });
});

// ---------------------------------------------------------------------------
// Cross-contamination between scans of identical content
// ---------------------------------------------------------------------------

describe('actions on one scan do not leak into another scan of the same file', () => {
  it('does not mark an untouched scan as deleted because a twin was deleted', async () => {
    const s = await openStore();
    // Two scans of byte-identical content.
    const first = makeScan({ id: 'twin-a', sha256: HASH_A, quarantined: true, scannedAt: '2026-01-01T10:00:00.000Z' });
    const second = makeScan({ id: 'twin-b', sha256: HASH_A, quarantined: false, scannedAt: '2026-01-02T10:00:00.000Z' });
    s.addScanResult(first);
    s.addScanResult(second);
    addQuarantine(s, first);

    // The FIRST one is deleted from quarantine.
    s.removeQuarantineRecord('twin-a');
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'twin-a', sha256: HASH_A, fileName: first.fileName, occurredAt: '2026-01-01T12:00:00.000Z',
    });

    const deletedOne = loadIncident(s, 'twin-a')!;
    const untouched = loadIncident(s, 'twin-b')!;

    expect(deletedOne.state).toBe(IncidentState.DELETED_FROM_QUARANTINE);
    // The second scan was never quarantined and never deleted.
    expect(untouched.state).toBe(IncidentState.NO_ACTION_TAKEN);
    expect(untouched.timeline.some((t) => t.kind === TimelineEventKind.DELETED)).toBe(false);
  });

  it('still surfaces the other scan action as a RELATIONSHIP, where "same content" is the point', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'twin-a', sha256: HASH_A, quarantined: true, scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addScanResult(makeScan({ id: 'twin-b', sha256: HASH_A, scannedAt: '2026-01-02T10:00:00.000Z' }));
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'twin-a', sha256: HASH_A, fileName: 'file.txt', occurredAt: '2026-01-01T12:00:00.000Z',
    });

    const untouched = loadIncident(s, 'twin-b')!;
    // Evidence, not history: it appears under related, not on the timeline.
    expect(untouched.related.some((r) => r.relationship === RelationshipType.RECORDED_ACTION)).toBe(true);
    expect(untouched.timeline.some((t) => t.kind === TimelineEventKind.DELETED)).toBe(false);
  });

  it('a pre-v6 delete stays "record missing" even when a twin has a delete event', async () => {
    const s = await openStore();
    s.addScanResult(makeScan({ id: 'twin-a', sha256: HASH_A, quarantined: true, scannedAt: '2026-01-01T10:00:00.000Z' }));
    s.addScanResult(makeScan({ id: 'legacy-twin', sha256: HASH_A, quarantined: true, scannedAt: '2026-01-03T10:00:00.000Z' }));
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'twin-a', sha256: HASH_A, fileName: 'file.txt', occurredAt: '2026-01-01T12:00:00.000Z',
    });

    // legacy-twin was quarantined, its record is gone, and nothing was
    // logged FOR IT — so it must say so rather than borrowing the twin's.
    expect(loadIncident(s, 'legacy-twin')!.state).toBe(IncidentState.QUARANTINE_RECORD_MISSING);
  });
});
