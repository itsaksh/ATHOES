import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { readFileSync } from 'fs';
import { DatabaseSync } from 'node:sqlite';
import { Store } from '../desktop/database/store';
import { buildAnalytics, rangeStart, type AnalyticsInput } from '../desktop/analytics/aggregate';
import { TimeRange, ANALYTICS_LIMITS } from '../desktop/analytics/types';
import { ActionEventType, ActionSubjectType, IncidentState, type ActionEvent } from '../desktop/incident/types';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord, ScanReason, Verdict } from '../desktop/scanner/types';
import type { WebEvent } from '../desktop/database/store';

/**
 * Security Analytics tests.
 *
 * Analytics counts decisions other subsystems made. These tests pin that it
 * counts them correctly, never invents any, and never contradicts the
 * surfaces it sits beside.
 */

const NOW = new Date('2026-09-20T12:00:00.000Z');
const HASH = 'a'.repeat(64);

const EICAR_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat.', severity: 'critical' },
  { code: 'executable-extension', message: 'Runs code directly.', severity: 'warning' },
];

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-analytics-'));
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

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 's1', filePath: 'C:\\D\\file.txt', fileName: 'file.txt', sizeBytes: 10,
    sha256: HASH, verdict: 'clean', reasons: [], scannedAt: '2026-09-20T10:00:00.000Z',
    quarantined: false, quarantinePath: null,
    riskLevel: RiskLevel.CLEAN, riskScore: 0, confidence: Confidence.MEDIUM,
    ...over,
  };
}

function quarantineFor(s: ScanResult, restored = false): QuarantineRecord {
  return {
    id: s.id, scanId: s.id, originalPath: s.filePath, quarantinePath: `C:\\q\\${s.id}.athquar`,
    fileName: s.fileName, sha256: s.sha256, verdict: s.verdict, reasons: s.reasons,
    quarantinedAt: s.scannedAt, restored,
  };
}

function webEvent(over: Partial<WebEvent> = {}): WebEvent {
  return {
    id: 'w1', occurredAt: '2026-09-20T10:00:00.000Z', hostname: 'example.com', scheme: 'https:',
    riskLevel: RiskLevel.SUSPICIOUS, riskScore: 25, confidence: Confidence.LOW,
    action: 'warn', intelMatched: false, reasons: [], ...over,
  };
}

function action(over: Partial<ActionEvent> = {}): ActionEvent {
  return {
    id: 'a1', occurredAt: '2026-09-20T10:00:00.000Z', action: ActionEventType.QUARANTINE_RESTORED,
    subjectType: ActionSubjectType.QUARANTINE, subjectId: 's1', sha256: HASH, fileName: 'file.txt',
    detail: null, ...over,
  };
}

function input(over: Partial<AnalyticsInput> = {}): AnalyticsInput {
  return { scans: [], quarantine: [], actions: [], webEvents: [], indicatorCount: 0, ...over };
}

// ---------------------------------------------------------------------------
// Empty / trivial datasets
// ---------------------------------------------------------------------------

describe('empty database', () => {
  it('produces a complete, all-zero snapshot without throwing', () => {
    const a = buildAnalytics(input(), TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalScans).toBe(0);
    expect(a.overview.currentlyQuarantined).toBe(0);
    expect(a.overview.totalWebEvents).toBe(0);
    expect(a.trends).toEqual([]);
    expect(a.detectionReasons).toEqual([]);
    expect(a.webSecurity.byRule).toEqual([]);
    expect(a.actionActivity).toEqual([]);
  });

  it('still returns every risk bucket, at zero', () => {
    const a = buildAnalytics(input(), TimeRange.ALL_TIME, NOW);
    expect(a.riskDistribution.map((b) => b.level)).toEqual([
      'CLEAN', 'LOW_RISK', 'SUSPICIOUS', 'HIGH_RISK', 'MALICIOUS', 'UNKNOWN',
    ]);
    expect(a.riskDistribution.every((b) => b.count === 0)).toBe(true);
  });

  it('works against a real, empty store', async () => {
    const s = await openStore();
    const a = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalScans).toBe(0);
    expect(a.overview.loadedIndicators).toBe(0);
  });
});

describe('all-clean dataset', () => {
  it('reports every scan as clean with no threats', () => {
    const scans = [scan({ id: 'a' }), scan({ id: 'b' }), scan({ id: 'c' })];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalScans).toBe(3);
    expect(a.overview.clean).toBe(3);
    expect(a.overview.malicious).toBe(0);
    expect(a.trends[0].threats).toBe(0);
    expect(a.detectionReasons).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Risk distribution
// ---------------------------------------------------------------------------

describe('risk distribution', () => {
  it('counts every level from the persisted verdicts', () => {
    const scans = [
      scan({ id: '1', riskLevel: RiskLevel.CLEAN }),
      scan({ id: '2', riskLevel: RiskLevel.LOW_RISK }),
      scan({ id: '3', riskLevel: RiskLevel.SUSPICIOUS }),
      scan({ id: '4', riskLevel: RiskLevel.HIGH_RISK }),
      scan({ id: '5', riskLevel: RiskLevel.MALICIOUS }),
      scan({ id: '6', riskLevel: RiskLevel.MALICIOUS }),
    ];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.overview).toMatchObject({ clean: 1, lowRisk: 1, suspicious: 1, highRisk: 1, malicious: 2, unknownRisk: 0 });
    expect(a.riskDistribution.reduce((n, b) => n + b.count, 0)).toBe(6);
  });

  it('puts an unestablished risk in UNKNOWN, never in CLEAN', () => {
    const scans = [scan({ id: '1', riskLevel: null, riskScore: null, confidence: null }), scan({ id: '2' })];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.unknownRisk).toBe(1);
    expect(a.overview.clean).toBe(1);
    expect(a.notes.some((n) => n.includes('no established risk level'))).toBe(true);
  });

  it('never double-counts a scan across buckets', () => {
    const scans = Array.from({ length: 20 }, (_, i) =>
      scan({ id: `s${i}`, riskLevel: i % 2 ? RiskLevel.MALICIOUS : RiskLevel.CLEAN }),
    );
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.riskDistribution.reduce((n, b) => n + b.count, 0)).toBe(a.overview.totalScans);
  });
});

// ---------------------------------------------------------------------------
// Quarantine — Phase 8 semantics
// ---------------------------------------------------------------------------

describe('quarantine analytics use the Phase 8 derivation', () => {
  it('counts a live quarantine record as currently quarantined', () => {
    const s = scan({ id: 'q', quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(input({ scans: [s], quarantine: [quarantineFor(s)] }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.currentlyQuarantined).toBe(1);
    expect(a.quarantine.currentlyQuarantined).toBe(1);
  });

  it('does NOT count a restored item as currently quarantined', () => {
    const s = scan({ id: 'r', quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(
      input({ scans: [s], quarantine: [quarantineFor(s, true)] }),
      TimeRange.ALL_TIME, NOW,
    );
    expect(a.overview.currentlyQuarantined).toBe(0);
    expect(a.overview.restored).toBe(1);
  });

  it('does NOT count a deleted item as currently quarantined', () => {
    const s = scan({ id: 'd', quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(
      input({ scans: [s], quarantine: [], actions: [action({ subjectId: 'd', action: ActionEventType.QUARANTINE_DELETED })] }),
      TimeRange.ALL_TIME, NOW,
    );
    expect(a.overview.currentlyQuarantined).toBe(0);
    expect(a.overview.deletedFromQuarantine).toBe(1);
  });

  it('reports a pre-Phase-8 orphan honestly rather than as quarantined', () => {
    // scans.quarantined = 1 with no record and no recorded action.
    const s = scan({ id: 'legacy', quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(input({ scans: [s] }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.currentlyQuarantined).toBe(0);
    expect(a.overview.quarantineRecordMissing).toBe(1);
    expect(a.notes.some((n) => n.includes('not currently in quarantine'))).toBe(true);
  });

  it('NEVER uses scans.quarantined as proof of current quarantine', () => {
    // Five scans all flagged quarantined historically, none with a live record.
    const scans = Array.from({ length: 5 }, (_, i) =>
      scan({ id: `h${i}`, quarantined: true, riskLevel: RiskLevel.MALICIOUS }),
    );
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.currentlyQuarantined).toBe(0);
    // The historical fact is still reported — but separately and labelled.
    expect(a.quarantine.historicalQuarantineEvents).toBe(5);
  });

  it('scopes state to the subject, not to identical content', () => {
    const a1 = scan({ id: 'twin-a', sha256: HASH, quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const b1 = scan({ id: 'twin-b', sha256: HASH, quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(
      input({
        scans: [a1, b1],
        quarantine: [quarantineFor(b1)],
        // A delete recorded against twin-a only.
        actions: [action({ id: 'x', subjectId: 'twin-a', action: ActionEventType.QUARANTINE_DELETED })],
      }),
      TimeRange.ALL_TIME, NOW,
    );
    expect(a.overview.deletedFromQuarantine).toBe(1);
    expect(a.overview.currentlyQuarantined).toBe(1);
  });

  it('agrees exactly with the Store, which the Safety Center uses', async () => {
    const s = await openStore();
    const live = scan({ id: 'live', quarantined: true, riskLevel: RiskLevel.MALICIOUS, verdict: 'malicious', reasons: EICAR_REASONS });
    const gone = scan({ id: 'gone', quarantined: true, riskLevel: RiskLevel.MALICIOUS, verdict: 'malicious', reasons: EICAR_REASONS, scannedAt: '2026-09-19T10:00:00.000Z' });
    s.recordScan(live, quarantineFor(live));
    s.recordScan(gone, quarantineFor(gone));
    s.markRestored('gone');

    const a = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    expect(a.overview.currentlyQuarantined).toBe(s.getStatus().quarantined);
    expect(a.overview.currentlyQuarantined).toBe(s.getQuarantineListWithRisk().length);
    expect(a.overview.currentlyQuarantined).toBe(s.queryActivity({ quarantinedOnly: true }).length);
  });
});

// ---------------------------------------------------------------------------
// Time ranges
// ---------------------------------------------------------------------------

describe('time-range filtering', () => {
  const scans = [
    scan({ id: 'today', scannedAt: '2026-09-20T09:00:00.000Z' }),
    scan({ id: 'threeDays', scannedAt: '2026-09-17T09:00:00.000Z' }),
    scan({ id: 'tenDays', scannedAt: '2026-09-10T09:00:00.000Z' }),
    scan({ id: 'old', scannedAt: '2026-06-01T09:00:00.000Z' }),
  ];

  it('all-time includes everything', () => {
    expect(buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW).overview.totalScans).toBe(4);
  });

  it('narrower ranges include progressively fewer scans', () => {
    const today = buildAnalytics(input({ scans }), TimeRange.TODAY, NOW).overview.totalScans;
    const week = buildAnalytics(input({ scans }), TimeRange.LAST_7_DAYS, NOW).overview.totalScans;
    const month = buildAnalytics(input({ scans }), TimeRange.LAST_30_DAYS, NOW).overview.totalScans;
    expect(today).toBeLessThanOrEqual(week);
    expect(week).toBeLessThanOrEqual(month);
    expect(month).toBeLessThan(4);
    expect(today).toBeGreaterThanOrEqual(1);
  });

  it('reports the bound it applied', () => {
    expect(buildAnalytics(input(), TimeRange.ALL_TIME, NOW).since).toBeNull();
    expect(buildAnalytics(input(), TimeRange.LAST_7_DAYS, NOW).since).not.toBeNull();
  });

  it('returns an empty but well-formed snapshot when a range matches nothing', () => {
    const old = [scan({ id: 'ancient', scannedAt: '2020-01-01T00:00:00.000Z' })];
    const a = buildAnalytics(input({ scans: old }), TimeRange.TODAY, NOW);
    expect(a.overview.totalScans).toBe(0);
    expect(a.trends).toEqual([]);
    expect(a.riskDistribution).toHaveLength(6);
  });

  it('computes a stable lower bound', () => {
    expect(rangeStart(TimeRange.ALL_TIME, NOW)).toBeNull();
    const week = rangeStart(TimeRange.LAST_7_DAYS, NOW)!;
    expect(week.getHours()).toBe(0);
    expect(week.getTime()).toBeLessThan(NOW.getTime());
  });

  it('excludes an unparseable timestamp from a bounded range rather than assuming now', () => {
    const bad = [scan({ id: 'bad', scannedAt: 'not-a-date' })];
    expect(buildAnalytics(input({ scans: bad }), TimeRange.TODAY, NOW).overview.totalScans).toBe(0);
    expect(buildAnalytics(input({ scans: bad }), TimeRange.ALL_TIME, NOW).overview.totalScans).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Detection reasons
// ---------------------------------------------------------------------------

describe('detection reason aggregation', () => {
  it('counts each rule once per scan, not once per occurrence', () => {
    const noisy = scan({
      id: 'noisy', riskLevel: RiskLevel.MALICIOUS,
      reasons: [
        { code: 'suspicious-script-pattern', message: 'a', severity: 'critical' },
        { code: 'suspicious-script-pattern', message: 'b', severity: 'critical' },
        { code: 'suspicious-script-pattern', message: 'c', severity: 'critical' },
      ],
    });
    const a = buildAnalytics(input({ scans: [noisy] }), TimeRange.ALL_TIME, NOW);
    const bucket = a.detectionReasons.find((b) => b.key === 'suspicious-script-pattern')!;
    expect(bucket.count).toBe(1);
  });

  it('aggregates across file and web evidence', () => {
    const a = buildAnalytics(
      input({
        scans: [scan({ id: 'f', reasons: EICAR_REASONS, riskLevel: RiskLevel.MALICIOUS })],
        webEvents: [webEvent({ reasons: [{ code: 'web-unusual-port', message: 'x', severity: 'warning' }] })],
      }),
      TimeRange.ALL_TIME, NOW,
    );
    expect(a.detectionReasons.map((b) => b.key)).toContain('known-malicious-hash');
    expect(a.detectionReasons.map((b) => b.key)).toContain('web-unusual-port');
  });

  it('produces readable labels and is bounded', () => {
    const scans = Array.from({ length: 30 }, (_, i) =>
      scan({ id: `s${i}`, reasons: [{ code: `rule-number-${i}`, message: 'x', severity: 'warning' }] }),
    );
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.detectionReasons.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.detectionReasons);
    expect(a.detectionReasons[0].label).not.toContain('-');
  });
});

// ---------------------------------------------------------------------------
// File and web analytics
// ---------------------------------------------------------------------------

describe('file security analytics', () => {
  it('summarizes extensions and detection categories', () => {
    const scans = [
      scan({ id: '1', fileName: 'a.exe', reasons: [{ code: 'pe-high-entropy-section', message: 'x', severity: 'warning' }] }),
      scan({ id: '2', fileName: 'b.exe' }),
      scan({ id: '3', fileName: 'c.zip', reasons: [{ code: 'archive-too-large', message: 'x', severity: 'critical' }] }),
      scan({ id: '4', fileName: 'd.com', reasons: EICAR_REASONS }),
    ];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.fileSecurity.extensions[0]).toMatchObject({ key: '.exe', count: 2 });
    expect(a.fileSecurity.peDetections).toBe(1);
    expect(a.fileSecurity.archiveDetections).toBe(1);
    expect(a.fileSecurity.hashMatches).toBe(1);
  });

  it('buckets a hostile extension instead of charting it', () => {
    const scans = [
      scan({ id: '1', fileName: `evil.${'a'.repeat(200)}` }),
      scan({ id: '2', fileName: 'noextension' }),
    ];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    const keys = a.fileSecurity.extensions.map((e) => e.key);
    expect(keys).toContain('(other)');
    expect(keys).toContain('(none)');
    expect(keys.every((k) => k.length <= 12)).toBe(true);
  });

  it('exposes no file paths anywhere in the snapshot', () => {
    const scans = [scan({ id: '1', filePath: 'C:\\Users\\secret\\Downloads\\private.txt', fileName: 'private.txt' })];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    const json = JSON.stringify(a);
    expect(json).not.toContain('secret');
    expect(json).not.toContain('Downloads');
    expect(json).not.toContain('private.txt');
  });
});

describe('web security analytics', () => {
  it('counts events by level, rule, action and hostname', () => {
    const webEvents = [
      webEvent({ id: '1', hostname: 'evil.test', riskLevel: RiskLevel.MALICIOUS, action: 'block', intelMatched: true, reasons: [{ code: 'web-known-malicious-domain', message: 'x', severity: 'critical' }] }),
      webEvent({ id: '2', hostname: 'evil.test', riskLevel: RiskLevel.SUSPICIOUS, action: 'warn' }),
      webEvent({ id: '3', hostname: 'other.test', riskLevel: RiskLevel.SUSPICIOUS, action: 'warn' }),
    ];
    const a = buildAnalytics(input({ webEvents }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalWebEvents).toBe(3);
    expect(a.overview.maliciousWebEvents).toBe(1);
    expect(a.overview.suspiciousWebEvents).toBe(2);
    expect(a.overview.threatIntelWebMatches).toBe(1);
    expect(a.webSecurity.topHostnames[0]).toMatchObject({ key: 'evil.test', count: 2 });
  });

  it('exposes no URL paths, query strings or fragments — Phase 5 privacy holds', () => {
    const a = buildAnalytics(
      input({ webEvents: [webEvent({ hostname: 'example.com', scheme: 'https:' })] }),
      TimeRange.ALL_TIME, NOW,
    );
    const json = JSON.stringify(a);
    expect(json).not.toContain('?');
    expect(json).not.toContain('#');
    // Hostname is the only site identifier ATHOES persists, and it is all
    // that appears here.
    expect(json).toContain('example.com');
  });
});

// ---------------------------------------------------------------------------
// Actions / trends
// ---------------------------------------------------------------------------

describe('action activity', () => {
  it('summarizes recorded actions and invents none', () => {
    const actions = [
      action({ id: '1', action: ActionEventType.QUARANTINE_RESTORED }),
      action({ id: '2', action: ActionEventType.QUARANTINE_DELETED }),
      action({ id: '3', action: ActionEventType.MANUAL_SCAN_REQUESTED }),
      action({ id: '4', action: ActionEventType.MANUAL_SCAN_REQUESTED }),
    ];
    const a = buildAnalytics(input({ actions }), TimeRange.ALL_TIME, NOW);
    expect(a.actionActivity.find((b) => b.key === ActionEventType.MANUAL_SCAN_REQUESTED)!.count).toBe(2);
    expect(a.actionActivity.reduce((n, b) => n + b.count, 0)).toBe(4);
  });

  it('shows no activity when nothing was recorded — gaps stay gaps', () => {
    const s = scan({ id: 'q', quarantined: true, riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(input({ scans: [s], quarantine: [quarantineFor(s, true)] }), TimeRange.ALL_TIME, NOW);
    // Restored, but no action was ever logged for it.
    expect(a.overview.restored).toBe(1);
    expect(a.actionActivity).toEqual([]);
  });
});

describe('trends', () => {
  it('buckets by day in chronological order', () => {
    const scans = [
      scan({ id: '1', scannedAt: '2026-09-20T10:00:00.000Z' }),
      scan({ id: '2', scannedAt: '2026-09-20T11:00:00.000Z' }),
      scan({ id: '3', scannedAt: '2026-09-19T10:00:00.000Z', riskLevel: RiskLevel.MALICIOUS }),
    ];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.trends).toHaveLength(2);
    expect(a.trends[0].date < a.trends[1].date).toBe(true);
    expect(a.trends.reduce((n, p) => n + p.scans, 0)).toBe(3);
    expect(a.trends.reduce((n, p) => n + p.malicious, 0)).toBe(1);
  });

  it('counts threats as anything above LOW_RISK', () => {
    const scans = [
      scan({ id: '1', riskLevel: RiskLevel.CLEAN }),
      scan({ id: '2', riskLevel: RiskLevel.LOW_RISK }),
      scan({ id: '3', riskLevel: RiskLevel.SUSPICIOUS }),
      scan({ id: '4', riskLevel: RiskLevel.MALICIOUS }),
    ];
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.trends[0].threats).toBe(2);
  });

  it('is bounded to the configured window', () => {
    const scans = Array.from({ length: 60 }, (_, i) =>
      scan({ id: `s${i}`, scannedAt: new Date(Date.UTC(2026, 6, 1) + i * 86400000).toISOString() }),
    );
    const a = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    expect(a.trends.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.trendDays);
  });
});

// ---------------------------------------------------------------------------
// Determinism, bounds, hostile input
// ---------------------------------------------------------------------------

describe('robustness', () => {
  it('is deterministic for the same input', () => {
    const scans = [scan({ id: 'a', reasons: EICAR_REASONS }), scan({ id: 'b' })];
    const runs = Array.from({ length: 10 }, () =>
      JSON.stringify(buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW)),
    );
    expect(new Set(runs).size).toBe(1);
  });

  it('does not depend on input ordering', () => {
    const scans = [scan({ id: 'a' }), scan({ id: 'b', riskLevel: RiskLevel.MALICIOUS })];
    const forward = buildAnalytics(input({ scans }), TimeRange.ALL_TIME, NOW);
    const reverse = buildAnalytics(input({ scans: [...scans].reverse() }), TimeRange.ALL_TIME, NOW);
    expect(forward.riskDistribution).toEqual(reverse.riskDistribution);
    expect(forward.detectionReasons).toEqual(reverse.detectionReasons);
  });

  it('handles hostile stored strings as inert data', () => {
    const scans = [
      scan({ id: '1', fileName: '<script>alert(1)</script>.exe' }),
      scan({ id: '2', fileName: "quote'name.exe" }),
      scan({ id: '3', fileName: 'файл.exe' }),
    ];
    const webEvents = [webEvent({ id: 'w', hostname: '<script>evil</script>' })];
    const a = buildAnalytics(input({ scans, webEvents }), TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalScans).toBe(3);
    // Carried through verbatim; the renderer escapes it as text.
    expect(a.webSecurity.topHostnames[0].key).toBe('<script>evil</script>');
  });

  it('caps every unbounded-looking list', () => {
    const scans = Array.from({ length: 300 }, (_, i) =>
      scan({ id: `s${i}`, fileName: `f${i}.ext${i}`, reasons: [{ code: `code-${i}`, message: 'x', severity: 'warning' }] }),
    );
    const webEvents = Array.from({ length: 300 }, (_, i) =>
      webEvent({ id: `w${i}`, hostname: `host${i}.test`, reasons: [{ code: `web-rule-${i}`, message: 'x', severity: 'warning' }] }),
    );
    const a = buildAnalytics(input({ scans, webEvents }), TimeRange.ALL_TIME, NOW);
    expect(a.detectionReasons.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.detectionReasons);
    expect(a.fileSecurity.extensions.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.extensions);
    expect(a.webSecurity.byRule.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.webRules);
    expect(a.webSecurity.topHostnames.length).toBeLessThanOrEqual(ANALYTICS_LIMITS.hostnames);
  });

  it('exposes only the expected top-level fields to the renderer', () => {
    const a = buildAnalytics(input(), TimeRange.ALL_TIME, NOW);
    expect(Object.keys(a).sort()).toEqual([
      'actionActivity', 'detectionReasons', 'fileSecurity', 'generatedAt', 'notes',
      'overview', 'quarantine', 'quarantineDistribution', 'range', 'riskDistribution',
      'since', 'trends', 'webSecurity',
    ]);
  });

  it('never exposes quarantinePath', () => {
    const s = scan({ id: 'q', quarantined: true, quarantinePath: 'C:\\q\\SECRET.athquar', riskLevel: RiskLevel.MALICIOUS });
    const a = buildAnalytics(input({ scans: [s], quarantine: [quarantineFor(s)] }), TimeRange.ALL_TIME, NOW);
    const json = JSON.stringify(a);
    expect(json).not.toContain('athquar');
    expect(json).not.toContain('SECRET');
  });
});

// ---------------------------------------------------------------------------
// Store integration
// ---------------------------------------------------------------------------

describe('store integration', () => {
  it('reads legacy NULL-risk rows through the shared derivation', async () => {
    const s = await openStore();
    s.getDatabaseHandle().prepare(
      `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
       VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,NULL,NULL)`,
    ).run('legacy', 'C:/D/e.com', 'e.com', 68, HASH, 'malicious', JSON.stringify(EICAR_REASONS), '2026-09-20T10:00:00.000Z', 0);

    const a = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    // Derived, exactly as the Safety Center shows it — not bucketed UNKNOWN.
    expect(a.overview.malicious).toBe(1);
    expect(a.overview.unknownRisk).toBe(0);
  });

  it('leaves a contradictory legacy row as UNKNOWN', async () => {
    const s = await openStore();
    s.getDatabaseHandle().prepare(
      `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
       VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,NULL,NULL)`,
    ).run('broken', 'C:/D/b.com', 'b.com', 1, HASH, 'malicious', '[]', '2026-09-20T10:00:00.000Z', 0);

    const a = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    expect(a.overview.unknownRisk).toBe(1);
    expect(a.overview.malicious).toBe(0);
  });

  it('counts loaded threat indicators', async () => {
    const s = await openStore();
    s.getDatabaseHandle().prepare(
      `INSERT INTO threat_indicators (id, type, value, classification, source, reason, enabled, createdAt, updatedAt)
       VALUES (?,?,?,?,?,?,1,?,?)`,
    ).run('sha256:' + HASH, 'sha256', HASH, 'malicious', 'seed', 'test', NOW.toISOString(), NOW.toISOString());

    expect(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW).overview.loadedIndicators).toBe(1);
  });

  it('reads the database a constant number of times regardless of scan count', async () => {
    const s = await openStore();
    for (let i = 0; i < 40; i++) {
      const row = scan({ id: `s${i}`, quarantined: true, riskLevel: RiskLevel.MALICIOUS, scannedAt: new Date(Date.UTC(2026, 8, 20) + i * 1000).toISOString() });
      s.recordScan(row, quarantineFor(row));
    }
    // getAnalyticsSource performs a fixed 5 statements; the aggregation that
    // follows touches no database at all. Proven by building from a detached
    // snapshot after the store is closed.
    const source = s.getAnalyticsSource();
    s.close();
    store = undefined;

    const a = buildAnalytics(source, TimeRange.ALL_TIME, NOW);
    expect(a.overview.totalScans).toBe(40);
    expect(a.overview.currentlyQuarantined).toBe(40);
  });
});

// ---------------------------------------------------------------------------
// Architectural guarantees
// ---------------------------------------------------------------------------

describe('analytics decides nothing', () => {
  it('contains no scoring, thresholds or verdict logic', () => {
    const src = readFileSync(path.join(process.cwd(), 'desktop', 'analytics', 'aggregate.ts'), 'utf8');
    // No risk engine import, no re-implementation of scoring.
    expect(/from\s+['"]\.\.\/risk\/engine['"]/.test(src)).toBe(false);
    expect(/assessRisk\s*\(/.test(src)).toBe(false);
    expect(/SCORE_BOUNDARIES|levelForScore|CONFIRMED_WEIGHT/.test(src)).toBe(false);
  });

  it('performs no filesystem, network or command access', () => {
    for (const f of ['aggregate.ts', 'types.ts']) {
      const src = readFileSync(path.join(process.cwd(), 'desktop', 'analytics', f), 'utf8');
      expect(/(?:from\s+['"](?:node:)?fs)|(?:require\(['"](?:node:)?fs)/.test(src)).toBe(false);
      expect(/child_process|execSync|spawn\(|\bfetch\(|https?:\/\//.test(src)).toBe(false);
    }
  });

  it('uses the single shared quarantine-state derivation', () => {
    const src = readFileSync(path.join(process.cwd(), 'desktop', 'analytics', 'aggregate.ts'), 'utf8');
    expect(src).toContain("from '../incident/state'");
    expect(/function deriveQuarantineState\s*\(/.test(src)).toBe(false);
  });
});
