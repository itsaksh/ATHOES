import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { readFileSync, existsSync } from 'fs';

import { Store } from '../desktop/database/store';
import { buildAnalytics } from '../desktop/analytics/aggregate';
import { TimeRange } from '../desktop/analytics/types';
import { listIncidents } from '../desktop/incident/builder';
import { ActionEventType, ActionSubjectType, IncidentState } from '../desktop/incident/types';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord, ScanReason } from '../desktop/scanner/types';
import type { WebEvent } from '../desktop/database/store';

import { buildReport, type ReportDataSource } from '../desktop/reports/build';
import { createReportDataSource } from '../desktop/reports/source';
import { renderReport, toMarkdown, toJson, suggestedFileName } from '../desktop/reports/render';
import {
  FindingKind,
  REPORT_LIMITS,
  ReportFormat,
  ReportType,
  type Report,
} from '../desktop/reports/types';

/**
 * Security Reports tests.
 *
 * A report must say exactly what ATHOES recorded — no more, no less, and
 * nothing it worked out for itself. These tests pin three things:
 *
 *   1. the numbers match the surfaces the report claims to describe
 *   2. nothing private leaks into the UI payload or an exported file
 *   3. the layer is structurally incapable of classifying, writing, or
 *      reaching anything it should not
 */

const HASH = 'c'.repeat(64);
const NOW = new Date('2026-09-20T12:00:00.000Z');

const MALICIOUS_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat.', severity: 'critical' },
  { code: 'executable-extension', message: 'Runs code directly.', severity: 'warning' },
];

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-reports-'));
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
    id: 's1',
    filePath: 'C:\\Users\\tester\\Downloads\\file.txt',
    fileName: 'file.txt',
    sizeBytes: 10,
    sha256: HASH,
    verdict: 'clean',
    reasons: [],
    scannedAt: '2026-09-20T10:00:00.000Z',
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    ...over,
  };
}

function maliciousScan(over: Partial<ScanResult> = {}): ScanResult {
  return scan({
    id: 'm1',
    fileName: 'invoice.pdf.exe',
    filePath: 'C:\\Users\\tester\\Downloads\\invoice.pdf.exe',
    verdict: 'malicious',
    reasons: MALICIOUS_REASONS,
    riskLevel: RiskLevel.MALICIOUS,
    riskScore: 100,
    confidence: Confidence.HIGH,
    ...over,
  });
}

function quarantineFor(s: ScanResult, restored = false): QuarantineRecord {
  return {
    id: s.id,
    scanId: s.id,
    originalPath: s.filePath,
    quarantinePath: `C:\\ATHOES\\quarantine\\${s.id}.athquar`,
    fileName: s.fileName,
    sha256: s.sha256,
    verdict: s.verdict,
    reasons: s.reasons,
    quarantinedAt: s.scannedAt,
    restored,
  };
}

function webEvent(over: Partial<WebEvent> = {}): WebEvent {
  return {
    id: 'w1',
    occurredAt: '2026-09-20T10:00:00.000Z',
    hostname: 'malware-test.example',
    scheme: 'https:',
    riskLevel: RiskLevel.MALICIOUS,
    riskScore: 100,
    confidence: Confidence.HIGH,
    action: 'block',
    intelMatched: true,
    reasons: [{ code: 'web-known-malicious-domain', message: 'Domain is on the local blocklist.', severity: 'critical' }],
    ...over,
  };
}

const ALL_TYPES = Object.values(ReportType);

function sourceFor(s: Store): ReportDataSource {
  return createReportDataSource(s);
}

function report(s: Store, type: ReportType, range: TimeRange = TimeRange.ALL_TIME): Report {
  return buildReport(sourceFor(s), type, range, NOW);
}

// ---------------------------------------------------------------------------
// Shape and completeness
// ---------------------------------------------------------------------------

describe('report shape', () => {
  it('builds every report type from an empty database', async () => {
    const s = await openStore();
    for (const type of ALL_TYPES) {
      const r = report(s, type);
      expect(r.type).toBe(type);
      expect(r.title.length).toBeGreaterThan(0);
      expect(r.metrics.length).toBeGreaterThan(0);
      expect(r.sections.length).toBeGreaterThan(0);
      expect(r.limitations.length).toBeGreaterThan(0);
      expect(r.generatedAt).toBe(NOW.toISOString());
    }
  });

  it('says nothing was recorded rather than implying everything was checked', async () => {
    const s = await openStore();
    const r = report(s, ReportType.SECURITY_OVERVIEW);
    const nothing = r.findings.find((f) => f.kind === FindingKind.NOTHING_RECORDED);
    expect(nothing).toBeDefined();
    expect(nothing!.text).toContain('not that activity was checked');
  });

  it('uses only the closed set of section kinds', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan(), null);
    const allowed = new Set(['metrics', 'bars', 'risk-bars', 'trend', 'table', 'notes']);
    for (const type of ALL_TYPES) {
      for (const section of report(s, type).sections) {
        expect(allowed.has(section.kind), `${type}: ${section.kind}`).toBe(true);
      }
    }
  });

  it('is deterministic for identical input', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan(), null);
    expect(JSON.stringify(report(s, ReportType.THREAT_ACTIVITY))).toBe(
      JSON.stringify(report(s, ReportType.THREAT_ACTIVITY)),
    );
  });
});

// ---------------------------------------------------------------------------
// Numbers agree with the surfaces they describe
// ---------------------------------------------------------------------------

describe('reports describe, never recalculate', () => {
  it('matches the analytics snapshot exactly', async () => {
    const s = await openStore();
    s.recordScan(scan({ id: 'c1' }), null);
    s.recordScan(maliciousScan({ id: 'm1' }), null);
    s.recordScan(
      scan({ id: 'x1', fileName: 'a.exe', verdict: 'suspicious', riskLevel: RiskLevel.SUSPICIOUS, riskScore: 30, confidence: Confidence.LOW }),
      null,
    );

    const snapshot = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    const r = report(s, ReportType.SECURITY_OVERVIEW);

    const value = (label: string) => r.metrics.find((m) => m.label === label)!.value;
    expect(value('Files scanned')).toBe(snapshot.overview.totalScans);
    expect(value('Malicious')).toBe(snapshot.overview.malicious);
    expect(value('Currently quarantined')).toBe(snapshot.overview.currentlyQuarantined);
    expect(value('Web events')).toBe(snapshot.overview.totalWebEvents);

    const bars = r.sections.find((x) => x.id === 'risk-distribution');
    expect(bars && bars.kind === 'risk-bars' && bars.buckets).toEqual(snapshot.riskDistribution);
  });

  it('takes per-item risk verbatim, including a refused assessment', async () => {
    // A row recorded malicious whose evidence no longer supports it: Phase 7
    // declines to assess it, and a report must carry that through as Unknown
    // rather than quietly showing Clean.
    const s = await openStore();
    s.recordScan(
      scan({ id: 'o1', verdict: 'malicious', reasons: [], riskLevel: null, riskScore: null, confidence: null }),
      null,
    );

    const r = report(s, ReportType.THREAT_ACTIVITY);
    const table = r.sections.find((x) => x.id === 'threat-items');
    expect(table && table.kind === 'table' && table.rows[0][2]).toBe('Unknown');
    expect(r.findings.some((f) => f.kind === FindingKind.UNKNOWN_RISK)).toBe(true);
  });

  it('uses the shared quarantine derivation, not the historical scan flag', async () => {
    // Restored: `scans.quarantined` stays 1 forever, but the file is not in
    // quarantine now. The report must agree with the Quarantine tab.
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.markRestored(m.id);
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: m.id,
    });

    const r = report(s, ReportType.QUARANTINE_ACTIVITY);
    const value = (label: string) => r.metrics.find((x) => x.label === label)!.value;
    expect(value('In quarantine now')).toBe(0);
    expect(value('Restored')).toBe(1);
    expect(value('Quarantined at some point')).toBe(1);

    const derived = listIncidents(s, { limit: 200 })[0];
    expect(derived.state).toBe(IncidentState.RESTORED);
    expect(r.findings.some((f) => f.kind === FindingKind.RESTORED_THREAT)).toBe(true);
  });

  it('reports a pre-Phase-8 orphan honestly', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.removeQuarantineRecord(m.id);

    const r = report(s, ReportType.QUARANTINE_ACTIVITY);
    expect(r.findings.some((f) => f.kind === FindingKind.QUARANTINE_RECORD_MISSING)).toBe(true);
    expect(r.metrics.find((x) => x.label === 'In quarantine now')!.value).toBe(0);
  });

  it('counts web activity from the recorded events only', async () => {
    const s = await openStore();
    s.addWebEvent(webEvent());
    s.addWebEvent(webEvent({ id: 'w2', riskLevel: RiskLevel.SUSPICIOUS, action: 'warn', intelMatched: false }));

    const r = report(s, ReportType.WEB_PROTECTION);
    const value = (label: string) => r.metrics.find((x) => x.label === label)!.value;
    expect(value('Recorded events')).toBe(2);
    expect(value('Malicious')).toBe(1);
    expect(value('Suspicious')).toBe(1);
    expect(value('Intelligence matches')).toBe(1);
  });

  it('lists recorded actions in the incident summary', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: m.id,
      fileName: m.fileName,
    });

    const r = report(s, ReportType.INCIDENT_SUMMARY);
    const actions = r.sections.find((x) => x.id === 'actions');
    expect(actions && actions.kind === 'table' && actions.rows.length).toBe(1);
    expect(actions && actions.kind === 'table' && actions.rows[0][0]).toBe('Deleted from quarantine');
  });
});

// ---------------------------------------------------------------------------
// No second scoring system
// ---------------------------------------------------------------------------

describe('reports classify nothing', () => {
  it('never puts a severity of its own on a finding', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan(), null);
    for (const type of ALL_TYPES) {
      for (const f of report(s, type).findings) {
        // The only level a finding may carry is one the engine produced.
        const allowed = [...Object.values(RiskLevel), 'UNKNOWN', null];
        expect(allowed).toContain(f.riskLevel);
        expect(Object.keys(f).sort()).toEqual(['count', 'kind', 'riskLevel', 'text']);
      }
    }
  });

  it('uses only the closed set of finding kinds', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ quarantined: true }), quarantineFor(maliciousScan({ quarantined: true })));
    s.addWebEvent(webEvent());
    const allowed = new Set<string>(Object.values(FindingKind));
    for (const type of ALL_TYPES) {
      for (const f of report(s, type).findings) expect(allowed.has(f.kind)).toBe(true);
    }
  });

  it('orders findings by the engine level, most serious first', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ id: 'm1' }), null);
    s.recordScan(
      scan({ id: 'x1', fileName: 'a.exe', verdict: 'suspicious', riskLevel: RiskLevel.SUSPICIOUS, riskScore: 30, confidence: Confidence.LOW }),
      null,
    );

    const findings = report(s, ReportType.SECURITY_OVERVIEW).findings;
    const malicious = findings.findIndex((f) => f.riskLevel === RiskLevel.MALICIOUS);
    const suspicious = findings.findIndex((f) => f.riskLevel === RiskLevel.SUSPICIOUS);
    expect(malicious).toBeGreaterThanOrEqual(0);
    expect(suspicious).toBeGreaterThan(malicious);
  });

  it('bounds findings and table rows', async () => {
    const s = await openStore();
    for (let i = 0; i < 60; i += 1) {
      s.recordScan(maliciousScan({ id: `m${i}`, fileName: `sample-${i}.exe` }), null);
    }
    for (const type of ALL_TYPES) {
      const r = report(s, type);
      expect(r.findings.length).toBeLessThanOrEqual(REPORT_LIMITS.findings);
      for (const section of r.sections) {
        if (section.kind === 'table') {
          expect(section.rows.length).toBeLessThanOrEqual(REPORT_LIMITS.incidents);
        }
      }
    }
  });
});

// ---------------------------------------------------------------------------
// Privacy
// ---------------------------------------------------------------------------

describe('reports leak nothing private', () => {
  async function populated(): Promise<Store> {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.recordScan(scan({ id: 'c1' }), null);
    s.addWebEvent(webEvent());
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: m.id,
      fileName: m.fileName,
    });
    return s;
  }

  it('never carries a full SHA-256, a file path or a quarantine path', async () => {
    const s = await populated();
    for (const type of ALL_TYPES) {
      const serialized = JSON.stringify(report(s, type));
      expect(serialized, type).not.toContain(HASH);
      expect(/[a-f0-9]{64}/.test(serialized), type).toBe(false);
      expect(serialized, type).not.toContain('C:\\Users');
      expect(serialized, type).not.toContain('athquar');
      expect(serialized, type).not.toContain('quarantinePath');
      expect(serialized, type).not.toContain('filePath');
      expect(serialized, type).not.toContain('originalPath');
    }
  });

  it('shortens the digest in Threat Activity rather than omitting identity', async () => {
    const s = await populated();
    const table = report(s, ReportType.THREAT_ACTIVITY).sections.find((x) => x.id === 'threat-items');
    expect(table && table.kind === 'table' && table.columns).toContain('SHA-256 (first 12)');
    const digest = table && table.kind === 'table' ? table.rows[0][6] : '';
    expect(digest).toBe(HASH.slice(0, 12));
    expect(digest.length).toBe(12);
  });

  it('keeps the hostname-only web model', async () => {
    const s = await populated();
    const serialized = JSON.stringify(report(s, ReportType.WEB_PROTECTION));
    expect(serialized).toContain('malware-test.example');
    expect(serialized).not.toContain('://');
    expect(/[?&][A-Za-z_]+=/.test(serialized)).toBe(false);
    expect(serialized).not.toContain('#');
  });

  it('sanitizes hostile file names before the renderer sees them', async () => {
    const s = await openStore();
    s.recordScan(
      maliciousScan({ id: 'h1', fileName: 'safe\u202Etxt.exe\u0000\u0007 C:\\Users\\bob\\secret.txt' }),
      null,
    );
    const serialized = JSON.stringify(report(s, ReportType.THREAT_ACTIVITY));
    expect(/[\u0000-\u001F]/.test(serialized)).toBe(false);
    expect(/[\u202A-\u202E]/.test(serialized)).toBe(false);
    expect(serialized).not.toContain('C:\\Users');
  });

  it('bounds an extremely long file name', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ id: 'l1', fileName: `${'x'.repeat(5000)}.exe` }), null);
    const table = report(s, ReportType.THREAT_ACTIVITY).sections.find((x) => x.id === 'threat-items');
    const name = table && table.kind === 'table' ? table.rows[0][0] : '';
    expect(name.length).toBeLessThanOrEqual(REPORT_LIMITS.cellText);
  });
});

// ---------------------------------------------------------------------------
// Time ranges
// ---------------------------------------------------------------------------

describe('time ranges', () => {
  it('excludes activity older than the window', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ id: 'old', scannedAt: '2026-01-01T10:00:00.000Z' }), null);
    s.recordScan(maliciousScan({ id: 'new', scannedAt: '2026-09-20T10:00:00.000Z' }), null);

    const today = buildReport(sourceFor(s), ReportType.THREAT_ACTIVITY, TimeRange.TODAY, NOW);
    const all = buildReport(sourceFor(s), ReportType.THREAT_ACTIVITY, TimeRange.ALL_TIME, NOW);

    const rows = (r: Report) => {
      const t = r.sections.find((x) => x.id === 'threat-items');
      return t && t.kind === 'table' ? t.rows.length : -1;
    };
    expect(rows(today)).toBe(1);
    expect(rows(all)).toBe(2);
    expect(today.since).not.toBeNull();
    expect(all.since).toBeNull();
  });

  it('reports an empty window without inventing activity', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ id: 'old', scannedAt: '2026-01-01T10:00:00.000Z' }), null);
    const r = buildReport(sourceFor(s), ReportType.SECURITY_OVERVIEW, TimeRange.TODAY, NOW);
    expect(r.metrics.find((m) => m.label === 'Files scanned')!.value).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Rendering and export
// ---------------------------------------------------------------------------

describe('report rendering', () => {
  async function populated(): Promise<Store> {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.addWebEvent(webEvent());
    return s;
  }

  it('renders Markdown containing the report content and the disclaimer', async () => {
    const s = await populated();
    const md = toMarkdown(report(s, ReportType.SECURITY_OVERVIEW));
    expect(md).toContain('# ATHOES Security Overview');
    expect(md).toContain('## Summary');
    expect(md).toContain('## Findings');
    expect(md).toContain('## Limitations');
    expect(md).toContain('deterministic ATHOES Risk Engine');
  });

  it('renders JSON that round-trips', async () => {
    const s = await populated();
    const r = report(s, ReportType.INCIDENT_SUMMARY);
    expect(JSON.parse(toJson(r))).toEqual(JSON.parse(JSON.stringify(r)));
  });

  it('escapes table-structure characters so a file name cannot forge a row', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ id: 'p1', fileName: 'evil|name|here.exe' }), null);
    const md = toMarkdown(report(s, ReportType.THREAT_ACTIVITY));
    expect(md).toContain('evil\\|name\\|here.exe');
    // The row still has the declared number of columns.
    const row = md.split('\n').find((l) => l.includes('evil'))!;
    expect(row.split(/(?<!\\)\|/).length - 2).toBe(8);
  });

  it('never writes a path or a full digest into an exported file', async () => {
    const s = await populated();
    for (const type of ALL_TYPES) {
      for (const format of Object.values(ReportFormat)) {
        const text = renderReport(buildReport(sourceFor(s), type, TimeRange.ALL_TIME, NOW), format);
        expect(text).not.toContain('C:\\Users');
        expect(text).not.toContain('athquar');
        expect(/[a-f0-9]{64}/.test(text)).toBe(false);
      }
    }
  });

  it('builds a filename from internal values only', async () => {
    const s = await openStore();
    s.recordScan(maliciousScan({ fileName: '../../etc/passwd' }), null);
    const r = report(s, ReportType.THREAT_ACTIVITY);
    for (const format of Object.values(ReportFormat)) {
      const name = suggestedFileName(r, format);
      expect(name.startsWith('athoes-threat-activity-')).toBe(true);
      expect(name).not.toContain('..');
      expect(name).not.toContain('/');
      expect(name).not.toContain('\\');
      expect(/^[A-Za-z0-9.-]+$/.test(name)).toBe(true);
    }
  });

  it('keeps exports comfortably under the size cap', async () => {
    const s = await openStore();
    for (let i = 0; i < 200; i += 1) s.recordScan(maliciousScan({ id: `m${i}`, fileName: `f-${i}.exe` }), null);
    for (const type of ALL_TYPES) {
      const text = renderReport(buildReport(sourceFor(s), type, TimeRange.ALL_TIME, NOW), ReportFormat.MARKDOWN);
      expect(Buffer.byteLength(text, 'utf8')).toBeLessThan(REPORT_LIMITS.exportBytes);
    }
  });
});

// ---------------------------------------------------------------------------
// Read-only guarantees
// ---------------------------------------------------------------------------

describe('reports are read-only', () => {
  it('exposes no write method on the data source', async () => {
    const s = await openStore();
    const source = createReportDataSource(s);
    expect(Object.keys(source).sort()).toEqual(['actionEvents', 'analytics', 'listIncidents']);
    for (const forbidden of [
      'addScanResult',
      'recordScan',
      'markRestored',
      'removeQuarantineRecord',
      'addWebEvent',
      'addActionEvent',
      'updateSettings',
      'getDatabaseHandle',
      'close',
    ]) {
      expect(forbidden in source).toBe(false);
    }
  });

  it('leaves every security surface byte-identical after building and exporting', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.addWebEvent(webEvent());

    const before = {
      status: JSON.stringify(s.getStatus()),
      scans: JSON.stringify(s.getRecentActivity(50)),
      quarantine: JSON.stringify(s.getQuarantineList()),
      web: JSON.stringify(s.getRecentWebEvents(50)),
      analytics: JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW)),
      actions: s.countActionEvents(),
      settings: JSON.stringify(s.getSettings()),
    };

    for (const type of ALL_TYPES) {
      for (const format of Object.values(ReportFormat)) {
        renderReport(buildReport(sourceFor(s), type, TimeRange.ALL_TIME, NOW), format);
      }
    }

    expect(JSON.stringify(s.getStatus())).toBe(before.status);
    expect(JSON.stringify(s.getRecentActivity(50))).toBe(before.scans);
    expect(JSON.stringify(s.getQuarantineList())).toBe(before.quarantine);
    expect(JSON.stringify(s.getRecentWebEvents(50))).toBe(before.web);
    expect(JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW))).toBe(before.analytics);
    expect(s.countActionEvents()).toBe(before.actions);
    expect(JSON.stringify(s.getSettings())).toBe(before.settings);
  });
});

// ---------------------------------------------------------------------------
// Architectural guarantees
// ---------------------------------------------------------------------------

const REPORTS_DIR = path.join(process.cwd(), 'desktop', 'reports');
const PURE_FILES = ['types.ts', 'build.ts', 'render.ts', 'source.ts'];

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
}
const readReports = (f: string) => stripComments(readFileSync(path.join(REPORTS_DIR, f), 'utf8'));
const readSource = (...p: string[]) => stripComments(readFileSync(path.join(process.cwd(), ...p), 'utf8'));

describe('the reports layer cannot reach security state', () => {
  it('never imports the Risk Engine or calls assessRisk', () => {
    for (const f of PURE_FILES) {
      const src = readReports(f);
      expect(/from\s+['"].*risk\/engine['"]/.test(src), f).toBe(false);
      expect(/assessRisk\s*\(/.test(src), f).toBe(false);
      expect(/levelForScore|CONFIRMED_WEIGHT|SCORE_BOUNDARIES|MEDIUM_WEIGHT/.test(src), f).toBe(false);
    }
  });

  it('never defines a second quarantine-state derivation', () => {
    for (const f of PURE_FILES) {
      expect(/function\s+deriveQuarantineState\s*\(/.test(readReports(f)), f).toBe(false);
    }
  });

  it('never calls a mutating store method or writes SQL', () => {
    const mutators = [
      'addScanResult',
      'recordScan',
      'addQuarantineRecord',
      'markRestored',
      'removeQuarantineRecord',
      'addWebEvent',
      'addActionEvent',
      'updateSettings',
      'getDatabaseHandle',
      'prepare(',
      'INSERT INTO',
      'UPDATE ',
      'DELETE FROM',
      'CREATE TABLE',
    ];
    for (const f of [...PURE_FILES]) {
      const src = readReports(f);
      for (const m of mutators) expect(src.includes(m), `${f} must not contain ${m}`).toBe(false);
    }
  });

  it('keeps the pure layer free of filesystem, process and network access', () => {
    for (const f of PURE_FILES) {
      const src = readReports(f);
      expect(/(?:from\s+['"](?:node:)?fs)|(?:require\(['"](?:node:)?fs)/.test(src), f).toBe(false);
      expect(/child_process|execSync|spawn\(|taskkill|netsh|advfirewall|powershell/i.test(src), f).toBe(false);
      expect(/\bfetch\s*\(|XMLHttpRequest|WebSocket/.test(src), f).toBe(false);
      expect(/from\s+['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]/.test(src), f).toBe(false);
      expect(/https?:\/\//.test(src), f).toBe(false);
      expect(/dialog\./.test(src), f).toBe(false);
    }
  });

  it('confines filesystem and dialog access to the IPC handler', () => {
    const src = readSource('desktop', 'ipc', 'reportHandlers.ts');
    // Exactly one write call, and it targets the dialog's own result.
    expect((src.match(/writeFile\(/g) || []).length).toBe(1);
    expect(src).toContain('await writeFile(result.filePath, contents');
    expect(/readFile|unlink|rmdir|readdir/.test(src)).toBe(false);
  });

  it('never reads an environment variable or makes a network request', () => {
    const src = readSource('desktop', 'ipc', 'reportHandlers.ts');
    expect(/process\.env/.test(src)).toBe(false);
    expect(/\bfetch\s*\(|https?:\/\/|node:https/.test(src)).toBe(false);
  });

  it('adds no HTTP route and no new database table', () => {
    expect(/report/i.test(readSource('desktop', 'api', 'server.ts'))).toBe(false);
    const migrations = readSource('desktop', 'database', 'migrations.ts');
    expect(/report/i.test(migrations)).toBe(false);
    expect([...migrations.matchAll(/version:\s*(\d+)/g)].map((m) => m[1])).toEqual(['1', '2', '3', '4', '5', '6']);
  });

  it('uses the shared sanitizer rather than its own copy', () => {
    const src = readReports('build.ts');
    expect(src).toContain("from '../shared/sanitize'");
    expect(/function\s+sanitizeText\s*\(/.test(src)).toBe(false);
  });
});

describe('the renderer receives only the intended report API', () => {
  it('exposes exactly two report channels through preload', () => {
    const src = readSource('desktop', 'preload.ts');
    const channels = [...src.matchAll(/'(athoes:(?:get|export)-report)'/g)].map((m) => m[1]);
    expect([...new Set(channels)].sort()).toEqual(['athoes:export-report', 'athoes:get-report']);
  });

  it('accepts no path, content or format outside the closed sets', () => {
    const src = readSource('desktop', 'ipc', 'reportHandlers.ts');
    // Only these three fields are ever read from the renderer payload.
    const reads = [...src.matchAll(/input\.([A-Za-z]+)/g)].map((m) => m[1]);
    expect([...new Set(reads)].sort()).toEqual(['format', 'range', 'type']);
    // The report is rebuilt in main; nothing from the renderer is written out.
    expect(src).toContain('const report = buildReport(source, type, range)');
    expect(src).toContain('const contents = renderReport(report, format)');
  });

  it('returns a basename, never a full path', () => {
    const src = readSource('desktop', 'ipc', 'reportHandlers.ts');
    expect(src).toContain('fileName: path.basename(result.filePath)');
    expect(/filePath:\s*result\.filePath/.test(src)).toBe(false);
  });

  it('renders report output as escaped text only', () => {
    const src = readSource('renderer', 'components', 'Reports.tsx');
    expect(src.includes('dangerouslySet' + 'InnerHTML')).toBe(false);
    expect(/eval\(|new Function|innerHTML\s*=/.test(src)).toBe(false);
    expect(/href=\{|src=\{/.test(src)).toBe(false);
  });

  it('shares the chart primitives with Analytics rather than duplicating them', () => {
    expect(existsSync(path.join(process.cwd(), 'renderer', 'components', 'charts.tsx'))).toBe(true);
    for (const component of ['Analytics.tsx', 'Reports.tsx']) {
      const src = readSource('renderer', 'components', component);
      expect(src, component).toContain("from './charts'");
      expect(/function\s+(BarList|RiskBars|TrendChart)\s*\(/.test(src), component).toBe(false);
    }
  });
});
