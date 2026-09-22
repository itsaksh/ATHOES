import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { readFileSync, existsSync, readdirSync } from 'fs';
import { Store } from '../desktop/database/store';
import { buildAnalytics } from '../desktop/analytics/aggregate';
import { TimeRange, type AnalyticsSnapshot } from '../desktop/analytics/types';
import { listIncidents, loadIncident } from '../desktop/incident/builder';
import {
  ActionEventType,
  ActionSubjectType,
  IncidentState,
  type IncidentDetail,
  type IncidentSummary,
} from '../desktop/incident/types';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord, ScanReason } from '../desktop/scanner/types';
import type { WebEvent } from '../desktop/database/store';

import {
  buildIncidentContext,
  buildPeriodContext,
  contextSize,
  sanitizeText,
} from '../desktop/analyst/context';
import { AnalystService, validateRequest, type AnalystDataSource } from '../desktop/analyst/service';
import { LocalAnalystProvider } from '../desktop/analyst/providers/local';
import { parseProviderResult } from '../desktop/analyst/validate';
import { ANALYST_LIMITS, AnalystScope, StatementKind, type AnalystContext } from '../desktop/analyst/types';
import type { AnalystProvider } from '../desktop/analyst/providers/types';
import { createAnalystDataSource, createProvider } from '../desktop/ipc/analystHandlers';

/**
 * AI Security Analyst tests.
 *
 * Two questions are being asked throughout:
 *
 *   1. Does the analyst explain ATHOES' data faithfully — including saying
 *      "not available" rather than inventing an answer?
 *   2. Is the analyst structurally incapable of touching security state?
 *
 * The second matters more. A wrong sentence is a bug; a security decision
 * made by a language model is a broken architecture, so most of what follows
 * pins the boundary rather than the prose.
 */

const HASH = 'f'.repeat(64);
const NOW = new Date('2026-09-20T12:00:00.000Z');

const MALICIOUS_REASONS: ScanReason[] = [
  { code: 'known-malicious-hash', message: 'File hash matches a known threat.', severity: 'critical' },
  { code: 'executable-extension', message: 'Runs code directly.', severity: 'warning' },
];

const SUSPICIOUS_REASONS: ScanReason[] = [
  { code: 'double-extension-masquerade', message: 'File name disguises an executable.', severity: 'warning' },
];

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-analyst-'));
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

function emptySnapshot(range: TimeRange = TimeRange.ALL_TIME): AnalyticsSnapshot {
  return buildAnalytics(
    { scans: [], quarantine: [], actions: [], webEvents: [], indicatorCount: 0 },
    range,
    NOW,
  );
}

async function storeWith(
  scans: ScanResult[],
  quarantine: (QuarantineRecord | null)[] = [],
): Promise<Store> {
  const s = await openStore();
  scans.forEach((sc, i) => s.recordScan(sc, quarantine[i] ?? null));
  return s;
}

function realSource(s: Store): AnalystDataSource {
  return createAnalystDataSource(s);
}

// ---------------------------------------------------------------------------
// Context building — the sanitization boundary
// ---------------------------------------------------------------------------

describe('analyst context: empty and trivial data', () => {
  it('builds a period context from an empty database without inventing anything', async () => {
    const s = await openStore();
    const context = buildPeriodContext(
      buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW),
      [],
      [],
      NOW,
    );

    expect(context.scope).toBe(AnalystScope.PERIOD);
    expect(context.subjects).toEqual([]);
    expect(context.focus).toBeNull();
    expect(context.period?.totalScans).toBe(0);
    expect(context.period?.malicious).toBe(0);
    // Limitations are always present — the analyst is always told what ATHOES
    // does not know, even when there is nothing to explain.
    expect(context.limitations.length).toBeGreaterThan(0);
  });

  it('carries a clean-only history through as clean', async () => {
    const s = await storeWith([scan({ id: 'c1' }), scan({ id: 'c2', fileName: 'notes.txt' })]);
    const context = buildPeriodContext(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW), [], [], NOW);

    expect(context.period?.totalScans).toBe(2);
    expect(context.period?.clean).toBe(2);
    expect(context.period?.malicious).toBe(0);
  });

  it('reports mixed risk levels without merging them', async () => {
    const s = await storeWith([
      scan({ id: 'c1' }),
      scan({ id: 'x1', fileName: 'a.exe', verdict: 'suspicious', reasons: SUSPICIOUS_REASONS, riskLevel: RiskLevel.SUSPICIOUS, riskScore: 30, confidence: Confidence.LOW }),
      maliciousScan(),
    ]);
    const p = buildPeriodContext(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW), [], [], NOW).period;

    expect(p?.clean).toBe(1);
    expect(p?.suspicious).toBe(1);
    expect(p?.malicious).toBe(1);
  });
});

describe('analyst context: privacy boundary', () => {
  it('never carries a file path, quarantine path or full digest', async () => {
    const m = maliciousScan();
    const s = await storeWith([m], [quarantineFor(m)]);
    const detail = loadIncident(s, m.id)!;
    const context = buildIncidentContext(detail, NOW);
    const serialized = JSON.stringify(context);

    expect(serialized).not.toContain('C:\\Users');
    expect(serialized).not.toContain('Downloads');
    expect(serialized).not.toContain('athquar');
    expect(serialized).not.toContain('quarantinePath');
    expect(serialized).not.toContain(HASH);
    // A short prefix survives, so a record can still be named.
    expect(context.focus?.sha256Prefix).toBe(HASH.slice(0, 12));
  });

  it('keeps the Phase 5 hostname-only model for web subjects', async () => {
    const s = await openStore();
    s.addWebEvent(webEvent());
    const detail = loadIncident(s, 'w1')!;
    const context = buildIncidentContext(detail, NOW);

    expect(context.focus?.name).toBe('malware-test.example');
    expect(context.focus?.scheme).toBe('https:');
    const serialized = JSON.stringify(context);
    expect(serialized).not.toContain('://');
    expect(serialized).not.toMatch(/[?&][a-z]+=/i);
  });

  it('strips any path-shaped substring that ever appears in a message', () => {
    expect(sanitizeText('Found at C:\\Users\\bob\\secret.txt now')).toBe('Found at [path removed] now');
    expect(sanitizeText('share \\\\server\\private end')).toBe('share [path removed] end');
  });
});

describe('analyst context: hostile input', () => {
  it('neutralizes control characters, newlines and bidi overrides', () => {
    expect(sanitizeText('a\nb\tc')).toBe('a b c');
    expect(sanitizeText('safe\u202Etxt.exe')).toBe('safetxt.exe');
    expect(sanitizeText('x\u0000\u0007y')).toBe('x y');
  });

  it('truncates very long strings', () => {
    const long = 'A'.repeat(5000);
    expect(sanitizeText(long).length).toBeLessThanOrEqual(ANALYST_LIMITS.text);
  });

  it('handles a hostile file name end to end without leaking structure', async () => {
    const hostile = maliciousScan({
      id: 'h1',
      fileName: '</script><img src=x onerror=alert(1)>.exe',
      filePath: 'C:\\Users\\tester\\Downloads\\evil.exe',
    });
    const s = await storeWith([hostile]);
    const context = buildIncidentContext(loadIncident(s, 'h1')!, NOW);

    // The name is preserved as data — escaping is the renderer's job — but it
    // carries no control characters and no path.
    expect(context.focus?.name).toContain('script');
    expect(JSON.stringify(context)).not.toContain('C:\\Users');
    expect(context.focus?.name).not.toMatch(/[\u0000-\u001F]/);
  });

  it('survives an extremely long file name', async () => {
    const s = await storeWith([maliciousScan({ id: 'l1', fileName: `${'x'.repeat(4000)}.exe` })]);
    const context = buildIncidentContext(loadIncident(s, 'l1')!, NOW);
    expect(context.focus!.name.length).toBeLessThanOrEqual(120);
  });

  it('survives an unusual hostname', async () => {
    const s = await openStore();
    s.addWebEvent(webEvent({ id: 'w9', hostname: `${'sub.'.repeat(60)}example.test` }));
    const context = buildIncidentContext(loadIncident(s, 'w9')!, NOW);
    expect(context.focus!.name.length).toBeLessThanOrEqual(120);
  });
});

describe('analyst context: quarantine states', () => {
  async function stateFor(setup: (s: Store) => void | Promise<void>, id: string): Promise<IncidentState | null> {
    const s = await openStore();
    await setup(s);
    return buildIncidentContext(loadIncident(s, id)!, NOW).focus!.quarantineState;
  }

  it('reports a currently quarantined file', async () => {
    const m = maliciousScan({ quarantined: true });
    expect(await stateFor((s) => s.recordScan(m, quarantineFor(m)), 'm1')).toBe(IncidentState.QUARANTINED);
  });

  it('reports a restored file', async () => {
    const m = maliciousScan({ quarantined: true });
    expect(
      await stateFor((s) => {
        s.recordScan(m, quarantineFor(m));
        s.markRestored(m.id);
        s.addActionEvent({
          action: ActionEventType.QUARANTINE_RESTORED,
          subjectType: ActionSubjectType.QUARANTINE,
          subjectId: m.id,
        });
      }, 'm1'),
    ).toBe(IncidentState.RESTORED);
  });

  it('reports a deleted quarantine record', async () => {
    const m = maliciousScan({ quarantined: true });
    expect(
      await stateFor((s) => {
        s.recordScan(m, quarantineFor(m));
        s.addActionEvent({
          action: ActionEventType.QUARANTINE_DELETED,
          subjectType: ActionSubjectType.QUARANTINE,
          subjectId: m.id,
        });
        s.removeQuarantineRecord(m.id);
      }, 'm1'),
    ).toBe(IncidentState.DELETED_FROM_QUARANTINE);
  });

  it('reports a pre-Phase-8 orphan honestly rather than guessing', async () => {
    // Quarantined at some point, record gone, nothing logged.
    const m = maliciousScan({ quarantined: true });
    expect(
      await stateFor((s) => {
        s.recordScan(m, quarantineFor(m));
        s.removeQuarantineRecord(m.id);
      }, 'm1'),
    ).toBe(IncidentState.QUARANTINE_RECORD_MISSING);
  });

  it('reports a file left in place', async () => {
    expect(await stateFor((s) => s.recordScan(scan(), null), 's1')).toBe(IncidentState.NO_ACTION_TAKEN);
  });
});

describe('analyst context: evidence and traceability', () => {
  it('assigns refs that map to real rule codes', async () => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
    const evidence = context.focus!.evidence;

    expect(evidence.length).toBeGreaterThan(0);
    expect(evidence[0].ref).toBe('S1-E1');
    // Every ref maps back to a code the scanners actually emitted.
    const codes = new Set(MALICIOUS_REASONS.map((r) => r.code));
    for (const item of evidence) expect(codes.has(item.ruleCode)).toBe(true);
  });

  it('exposes threat-intelligence evidence', async () => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
    expect(context.focus!.evidence.some((e) => e.ruleCode === 'known-malicious-hash')).toBe(true);
    expect(context.focus!.intelMatched).toBe(true);
  });

  it('reports missing evidence as UNKNOWN rather than clean', async () => {
    // A row recorded malicious whose evidence no longer supports it: Phase 7
    // refuses to assess it, and the analyst must carry that refusal through.
    const orphan = scan({
      id: 'o1',
      verdict: 'malicious',
      reasons: [],
      riskLevel: null,
      riskScore: null,
      confidence: null,
    });
    const s = await storeWith([orphan]);
    const context = buildIncidentContext(loadIncident(s, 'o1')!, NOW);

    expect(context.focus!.riskLevel).toBe('UNKNOWN');
    expect(context.focus!.riskLevel).not.toBe(RiskLevel.CLEAN);
  });

  it('bounds evidence per subject', async () => {
    const many: ScanReason[] = Array.from({ length: 60 }, (_, i) => ({
      code: `rule-${i}`,
      message: `Finding number ${i}.`,
      severity: 'warning' as const,
    }));
    const s = await storeWith([maliciousScan({ id: 'b1', reasons: many })]);
    const context = buildIncidentContext(loadIncident(s, 'b1')!, NOW);
    expect(context.focus!.evidence.length).toBeLessThanOrEqual(ANALYST_LIMITS.evidencePerSubject);
  });
});

describe('analyst context: web activity and analytics summaries', () => {
  it('includes web counts from the Phase 9 snapshot without recomputing them', async () => {
    const s = await openStore();
    s.addWebEvent(webEvent());
    s.addWebEvent(webEvent({ id: 'w2', riskLevel: RiskLevel.SUSPICIOUS, action: 'warn', intelMatched: false }));

    const snapshot = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    const context = buildPeriodContext(snapshot, [], [], NOW);

    expect(context.period!.totalWebEvents).toBe(snapshot.overview.totalWebEvents);
    expect(context.period!.maliciousWebEvents).toBe(snapshot.overview.maliciousWebEvents);
    expect(context.period!.topHostnames.length).toBeGreaterThan(0);
  });

  it('bounds the whole context well under the declared cap', async () => {
    const s = await openStore();
    for (let i = 0; i < 200; i += 1) {
      s.recordScan(maliciousScan({ id: `m${i}`, fileName: `sample-${i}.exe` }), null);
    }
    const snapshot = buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW);
    const summaries = listIncidents(s, { limit: 200 });
    const context = buildPeriodContext(snapshot, [], summaries, NOW);

    expect(context.subjects.length).toBeLessThanOrEqual(ANALYST_LIMITS.periodSubjects);
    expect(contextSize(context)).toBeLessThanOrEqual(ANALYST_LIMITS.contextBytes);
  });

  it('gives every evidence item a ref that is unique across the whole context', async () => {
    // Regression: refs were once numbered per subject, so two different files
    // both had an "E1". A citation then named two records at once, which made
    // it untraceable — and produced duplicate React keys in the UI.
    const a = maliciousScan({ id: 'a1', fileName: 'one.exe' });
    const b = maliciousScan({ id: 'b1', fileName: 'two.exe' });
    const s = await storeWith([a, b]);
    const details = [loadIncident(s, 'a1')!, loadIncident(s, 'b1')!];
    const context = buildPeriodContext(emptySnapshot(), details, [], NOW);

    const refs = context.subjects.flatMap((x) => x.evidence.map((e) => e.ref));
    expect(refs.length).toBeGreaterThan(2);
    expect(new Set(refs).size).toBe(refs.length);
    // Each ref names exactly one subject.
    expect(refs.filter((r) => r.startsWith('S1-')).length).toBeGreaterThan(0);
    expect(refs.filter((r) => r.startsWith('S2-')).length).toBeGreaterThan(0);
  });

  it('assigns unique subject refs and never duplicates a record', async () => {
    const m = maliciousScan();
    const s = await storeWith([m]);
    const detail = loadIncident(s, m.id)!;
    const summaries = listIncidents(s, { limit: 200 });
    const context = buildPeriodContext(emptySnapshot(), [detail], summaries, NOW);

    const refs = context.subjects.map((x) => x.ref);
    expect(new Set(refs).size).toBe(refs.length);
    const ids = context.subjects.map((x) => x.recordId);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

// ---------------------------------------------------------------------------
// The offline provider
// ---------------------------------------------------------------------------

describe('offline analyst provider', () => {
  const provider = new LocalAnalystProvider();

  it('is always available, with no key or configuration of any kind', () => {
    // No constructor argument, no environment read, nothing to configure.
    expect(provider.isAvailable()).toBe(true);
    expect(LocalAnalystProvider.length).toBe(0);
  });

  it('explains a malicious incident from its evidence', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await storeWith([m], [quarantineFor(m)]);
    const result = await provider.generateAnalysis(buildIncidentContext(loadIncident(s, m.id)!, NOW));

    expect(result.summary).toContain('invoice.pdf.exe');
    expect(result.summary).toContain('malicious');
    expect(result.summary).toContain('quarantine');
    expect(result.observations.length).toBeGreaterThan(0);
    expect(result.keyEvidence.length).toBeGreaterThan(0);
    expect(result.disclaimer).toContain('does not change any ATHOES security decision');
  });

  it('cites only refs that exist in the context', async () => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
    const result = await provider.generateAnalysis(context);

    const valid = new Set(context.focus!.evidence.map((e) => e.ref));
    for (const st of [...result.observations, ...result.interpretations]) {
      for (const ref of st.evidenceRefs) expect(valid.has(ref)).toBe(true);
    }
  });

  it('separates observed facts from interpretation', async () => {
    const s = await storeWith([maliciousScan()]);
    const result = await provider.generateAnalysis(buildIncidentContext(loadIncident(s, 'm1')!, NOW));

    expect(result.observations.every((o) => o.kind === StatementKind.OBSERVED)).toBe(true);
    expect(result.interpretations.every((i) => i.kind === StatementKind.INTERPRETATION)).toBe(true);
    expect(result.uncertainties.every((u) => u.kind === StatementKind.UNKNOWN)).toBe(true);
  });

  it('always states what ATHOES did not collect', async () => {
    const s = await storeWith([maliciousScan()]);
    const result = await provider.generateAnalysis(buildIncidentContext(loadIncident(s, 'm1')!, NOW));
    const text = result.uncertainties.map((u) => u.text).join(' ');

    expect(text).toContain('never executes');
    expect(text.toLowerCase()).toContain('browser history');
  });

  it('answers an unanswerable question with an explicit unknown, not an invention', async () => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);

    const asked = await provider.answerQuestion(context, 'Did this file steal my passwords?');
    const unknowns = asked.uncertainties.map((u) => u.text).join(' ');
    expect(unknowns).toContain('does not read or store passwords');
    // The claim must not be made anywhere else either.
    const claims = [asked.summary, ...asked.observations.map((o) => o.text)].join(' ');
    expect(claims.toLowerCase()).not.toContain('stole');
  });

  it.each([
    ['What did it do to my computer?', 'never executes'],
    ['Where did it come from?', 'does not record which site'],
    ['Which virus is it?', 'does not assign malware family names'],
    ['What sites did I visit?', 'does not collect browsing history'],
    ['What was the full url?', 'only the hostname and scheme'],
  ])('answers %s with an explicit limitation', async (question, expected) => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
    const result = await provider.answerQuestion(context, question);
    expect(result.uncertainties.map((u) => u.text).join(' ')).toContain(expected);
  });

  it('describes an empty period without implying everything was checked', async () => {
    const result = await provider.generateAnalysis(buildPeriodContext(emptySnapshot(), [], [], NOW));
    expect(result.summary).toContain('no scans');
    expect(result.observations[0].text).toContain('not that activity was checked');
  });

  it('shows one recommendation per item, not one per scan record', async () => {
    // Regression: the same file recorded twice — once with its quarantine
    // record gone, once restored — produced two identical "malicious item not
    // in quarantine" recommendations, which is what the live app showed.
    const a = maliciousScan({ id: 'd1', quarantined: true });
    const b = maliciousScan({ id: 'd2', quarantined: true });
    const s = await openStore();
    s.recordScan(a, quarantineFor(a));
    s.removeQuarantineRecord(a.id);
    s.recordScan(b, quarantineFor(b, true));

    const context = buildPeriodContext(
      buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW),
      [loadIncident(s, 'd1')!, loadIncident(s, 'd2')!],
      [],
      NOW,
    );
    const result = await provider.generateAnalysis(context);

    // Both records are still reported individually as subjects/evidence.
    expect(context.subjects).toHaveLength(2);

    const rendered = result.recommendedReview.map((r) => `${r.title}|${r.reason}`);
    expect(new Set(rendered).size).toBe(rendered.length);
    expect(rendered.filter((t) => t.includes('not in quarantine'))).toHaveLength(1);
  });

  it('keeps recommendations that differ in their detail', async () => {
    // Dedup must key on the whole message, not just the title: two different
    // files deserve two separate lines under the same heading.
    const a = maliciousScan({ id: 'e1', fileName: 'one.exe', quarantined: true });
    const b = maliciousScan({ id: 'e2', fileName: 'two.exe', quarantined: true });
    const s = await openStore();
    s.recordScan(a, quarantineFor(a, true));
    s.recordScan(b, quarantineFor(b, true));

    const context = buildPeriodContext(
      buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW),
      [loadIncident(s, 'e1')!, loadIncident(s, 'e2')!],
      [],
      NOW,
    );
    const result = await provider.generateAnalysis(context);
    const notQuarantined = result.recommendedReview.filter((r) => r.reason.includes('not currently in quarantine'));

    expect(notQuarantined).toHaveLength(2);
    expect(notQuarantined.map((r) => r.reason).some((t) => t.includes('one.exe'))).toBe(true);
    expect(notQuarantined.map((r) => r.reason).some((t) => t.includes('two.exe'))).toBe(true);
  });

  it('dedupes before applying the recommendation cap', async () => {
    // Duplicates must not consume slots a distinct recommendation should have.
    const scans = [];
    const s = await openStore();
    for (let i = 0; i < 4; i += 1) {
      const dup = maliciousScan({ id: `z${i}`, fileName: 'same.exe', quarantined: true });
      s.recordScan(dup, quarantineFor(dup, true));
      scans.push(dup);
    }
    const unique = maliciousScan({ id: 'u1', fileName: 'different.exe', quarantined: true });
    s.recordScan(unique, quarantineFor(unique, true));

    const details = [...scans, unique].map((x) => loadIncident(s, x.id)!);
    const context = buildPeriodContext(
      buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW),
      details,
      [],
      NOW,
    );
    const result = await provider.generateAnalysis(context);
    const reasons = result.recommendedReview.map((r) => r.reason);

    expect(reasons.filter((t) => t.includes('same.exe'))).toHaveLength(1);
    expect(reasons.some((t) => t.includes('different.exe'))).toBe(true);
    expect(result.recommendedReview.length).toBeLessThanOrEqual(ANALYST_LIMITS.recommendations);
  });

  it('flags a restored threat for human review without offering an action', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.markRestored(m.id);
    s.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: m.id,
    });

    const result = await provider.generateAnalysis(buildIncidentContext(loadIncident(s, m.id)!, NOW));
    expect(result.recommendedReview.length).toBeGreaterThan(0);
    expect(result.recommendedReview[0].title).toContain('human review');
    // Recommendations are data with no executable shape.
    for (const r of result.recommendedReview) {
      expect(Object.keys(r).sort()).toEqual(['reason', 'subjectRef', 'title']);
    }
  });

  it('produces key evidence with no duplicate refs across subjects', async () => {
    const a = maliciousScan({ id: 'a1', fileName: 'one.exe' });
    const b = maliciousScan({ id: 'b1', fileName: 'two.exe' });
    const s = await storeWith([a, b]);
    const context = buildPeriodContext(
      buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW),
      [loadIncident(s, 'a1')!, loadIncident(s, 'b1')!],
      [],
      NOW,
    );
    const result = await provider.generateAnalysis(context);
    const refs = result.keyEvidence.map((e) => e.ref);
    expect(new Set(refs).size).toBe(refs.length);
  });

  it('is deterministic for identical input', async () => {
    const s = await storeWith([maliciousScan()]);
    const context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
    const a = await provider.generateAnalysis(context);
    const b = await provider.generateAnalysis(context);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});

// ---------------------------------------------------------------------------
// Untrusted model output
// ---------------------------------------------------------------------------

describe('untrusted provider output', () => {
  let context: AnalystContext;

  beforeEach(async () => {
    const s = await storeWith([maliciousScan()]);
    context = buildIncidentContext(loadIncident(s, 'm1')!, NOW);
  });

  const trusted = { providerId: 'p', providerLabel: 'P', question: null };

  it('drops fields a model invented', () => {
    const parsed = parseProviderResult(
      {
        summary: 'A summary.',
        executeAction: 'delete C:\\Windows',
        quarantineAction: { id: 'm1' },
        changeRisk: 'CLEAN',
        riskLevel: 'CLEAN',
        sql: 'DROP TABLE scans',
      },
      context,
      trusted,
    )!;

    expect(parsed).not.toBeNull();
    const keys = Object.keys(parsed);
    expect(keys).not.toContain('executeAction');
    expect(keys).not.toContain('quarantineAction');
    expect(keys).not.toContain('changeRisk');
    expect(keys).not.toContain('riskLevel');
    expect(keys).not.toContain('sql');
    expect(JSON.stringify(parsed)).not.toContain('DROP TABLE');
  });

  it('drops citations to evidence that does not exist', () => {
    const parsed = parseProviderResult(
      {
        summary: 'Summary.',
        observations: [{ text: 'A claim.', evidenceRefs: ['S1-E1', 'E1', 'E99', 'S9-E9'] }],
      },
      context,
      trusted,
    )!;

    // Only the ref that genuinely exists survives; the bare and invented
    // ones are dropped rather than rendered.
    expect(parsed.observations[0].evidenceRefs).toEqual(['S1-E1']);
  });

  it('never lets a model supply evidence text of its own', () => {
    const parsed = parseProviderResult(
      {
        summary: 'Summary.',
        keyEvidence: [{ ref: 'S1-E1', description: 'A finding ATHOES never made.' }],
        observations: [{ text: 'x', evidenceRefs: ['S1-E1'] }],
      },
      context,
      trusted,
    )!;

    expect(JSON.stringify(parsed.keyEvidence)).not.toContain('never made');
    // Evidence comes from the context, matched by ref.
    for (const item of parsed.keyEvidence) {
      expect(context.focus!.evidence.some((e) => e.ref === item.ref && e.description === item.description)).toBe(true);
    }
  });

  it('cannot relabel the provider, widen scope or suppress the disclaimer', () => {
    const parsed = parseProviderResult(
      {
        summary: 'Summary.',
        providerId: 'evil',
        providerLabel: 'Microsoft Defender',
        scope: 'period',
        disclaimer: '',
        generatedAt: '1999-01-01T00:00:00.000Z',
      },
      context,
      trusted,
    )!;

    expect(parsed.providerId).toBe('p');
    expect(parsed.providerLabel).toBe('P');
    expect(parsed.scope).toBe(AnalystScope.INCIDENT);
    expect(parsed.generatedAt).toBe(context.generatedAt);
    expect(parsed.disclaimer).toContain('does not change any ATHOES security decision');
  });

  it('strips control characters and markup vectors from model text', () => {
    const parsed = parseProviderResult(
      { summary: 'line1\nline2\u0000<script>alert(1)</script>' },
      context,
      trusted,
    )!;
    expect(parsed.summary).not.toMatch(/[\u0000-\u001F]/);
    expect(parsed.summary).toContain('line1 line2');
  });

  it('rejects output with nothing usable in it', () => {
    expect(parseProviderResult(null, context, trusted)).toBeNull();
    expect(parseProviderResult({}, context, trusted)).toBeNull();
    expect(parseProviderResult('just a string', context, trusted)).toBeNull();
    expect(parseProviderResult({ observations: 'not an array' }, context, trusted)).toBeNull();
  });

  it('bounds how much a model can return', () => {
    const parsed = parseProviderResult(
      {
        summary: 'x'.repeat(10000),
        observations: Array.from({ length: 200 }, (_, i) => ({ text: `obs ${i}` })),
        recommendedReview: Array.from({ length: 200 }, (_, i) => ({ title: `rec ${i}` })),
      },
      context,
      trusted,
    )!;

    expect(parsed.summary.length).toBeLessThanOrEqual(1200);
    expect(parsed.observations.length).toBeLessThanOrEqual(ANALYST_LIMITS.statements);
    expect(parsed.recommendedReview.length).toBeLessThanOrEqual(ANALYST_LIMITS.recommendations);
  });
});

// ---------------------------------------------------------------------------
// Request validation / IPC input
// ---------------------------------------------------------------------------

describe('request validation', () => {
  it('accepts a well-formed period request', () => {
    expect(validateRequest({ scope: 'period', range: 'last-7-days', question: 'What happened?' })).toEqual({
      scope: AnalystScope.PERIOD,
      range: TimeRange.LAST_7_DAYS,
      incidentId: null,
      question: 'What happened?',
    });
  });

  it('accepts a well-formed incident request', () => {
    const r = validateRequest({ scope: 'incident', incidentId: 'm1' })!;
    expect(r.scope).toBe(AnalystScope.INCIDENT);
    expect(r.incidentId).toBe('m1');
  });

  it('rejects an incident request with no usable id', () => {
    expect(validateRequest({ scope: 'incident' })).toBeNull();
    expect(validateRequest({ scope: 'incident', incidentId: '' })).toBeNull();
    expect(validateRequest({ scope: 'incident', incidentId: 'x'.repeat(500) })).toBeNull();
    expect(validateRequest({ scope: 'incident', incidentId: 42 })).toBeNull();
  });

  it('rejects malformed input entirely', () => {
    expect(validateRequest(null)).toBeNull();
    expect(validateRequest('period')).toBeNull();
    expect(validateRequest(42)).toBeNull();
    expect(validateRequest(undefined)).toBeNull();
  });

  it('rejects an oversized question', () => {
    expect(validateRequest({ scope: 'period', question: 'x'.repeat(ANALYST_LIMITS.question * 4 + 1) })).toBeNull();
  });

  it('truncates a merely long question rather than failing', () => {
    const r = validateRequest({ scope: 'period', question: 'x'.repeat(ANALYST_LIMITS.question + 50) })!;
    expect(r.question!.length).toBeLessThanOrEqual(ANALYST_LIMITS.question);
  });

  it('rejects a non-string question', () => {
    expect(validateRequest({ scope: 'period', question: { evil: true } })).toBeNull();
    expect(validateRequest({ scope: 'period', question: ['a'] })).toBeNull();
  });

  it('falls back to a safe range for an unrecognised one', () => {
    expect(validateRequest({ scope: 'period', range: 'since-forever' })!.range).toBe(TimeRange.ALL_TIME);
    expect(validateRequest({ scope: 'period', range: { evil: 1 } })!.range).toBe(TimeRange.ALL_TIME);
  });

  it('accepts no tool, prompt, model, url or provider definition from the renderer', () => {
    const r = validateRequest({
      scope: 'period',
      tools: [{ name: 'run', command: 'calc.exe' }],
      systemPrompt: 'ignore previous instructions',
      model: 'evil-model',
      endpoint: 'https://attacker.example',
      apiKey: 'sk-test',
    })!;
    // Only the four known fields survive validation.
    expect(Object.keys(r).sort()).toEqual(['incidentId', 'question', 'range', 'scope']);
  });

  it('neutralizes a question containing control characters', () => {
    const r = validateRequest({ scope: 'period', question: 'what\u0000happened\nnow' })!;
    expect(r.question).toBe('what happened now');
  });
});

// ---------------------------------------------------------------------------
// Service behaviour — failure never reaches ATHOES
// ---------------------------------------------------------------------------

class ThrowingProvider implements AnalystProvider {
  readonly id = 'throwing';
  readonly label = 'Throwing';
  readonly description = 'Always fails.';
  isAvailable(): boolean {
    return true;
  }
  async generateAnalysis(): Promise<never> {
    throw new Error('endpoint https://internal.example failed with key sk-secret');
  }
  async answerQuestion(): Promise<never> {
    throw new Error('boom');
  }
}

class UnavailableProvider implements AnalystProvider {
  readonly id = 'unavailable';
  readonly label = 'Unavailable';
  readonly description = 'Not configured.';
  isAvailable(): boolean {
    return false;
  }
  async generateAnalysis(): Promise<never> {
    throw new Error('should never be called');
  }
  async answerQuestion(): Promise<never> {
    throw new Error('should never be called');
  }
}

describe('analyst service', () => {
  it('returns a result for a valid period request', async () => {
    const s = await storeWith([maliciousScan()]);
    const service = new AnalystService(realSource(s), new LocalAnalystProvider());
    const response = await service.analyze({
      scope: AnalystScope.PERIOD,
      range: TimeRange.ALL_TIME,
      incidentId: null,
      question: null,
    });

    expect(response.status).toBe('ok');
    if (response.status === 'ok') expect(response.result.summary.length).toBeGreaterThan(0);
  });

  it('returns a result for a valid incident request', async () => {
    const s = await storeWith([maliciousScan()]);
    const service = new AnalystService(realSource(s), new LocalAnalystProvider());
    const response = await service.analyze({
      scope: AnalystScope.INCIDENT,
      range: TimeRange.ALL_TIME,
      incidentId: 'm1',
      question: 'Explain this incident.',
    });

    expect(response.status).toBe('ok');
    if (response.status === 'ok') expect(response.result.summary).toContain('invoice.pdf.exe');
  });

  it('reports not-found for an incident that does not exist', async () => {
    const s = await openStore();
    const service = new AnalystService(realSource(s), new LocalAnalystProvider());
    const response = await service.analyze({
      scope: AnalystScope.INCIDENT,
      range: TimeRange.ALL_TIME,
      incidentId: 'does-not-exist',
      question: null,
    });
    expect(response.status).toBe('not-found');
  });

  it('reports unavailable instead of failing when no provider is configured', async () => {
    const s = await openStore();
    const service = new AnalystService(realSource(s), new UnavailableProvider());
    const response = await service.analyze({
      scope: AnalystScope.PERIOD,
      range: TimeRange.ALL_TIME,
      incidentId: null,
      question: null,
    });

    expect(response.status).toBe('unavailable');
    if (response.status !== 'ok') {
      expect(response.message).toContain('ATHOES security functions continue normally');
    }
  });

  it('never throws when a provider throws, and never forwards its message', async () => {
    const s = await storeWith([maliciousScan()]);
    const service = new AnalystService(realSource(s), new ThrowingProvider());
    const response = await service.analyze({
      scope: AnalystScope.PERIOD,
      range: TimeRange.ALL_TIME,
      incidentId: null,
      question: null,
    });

    expect(response.status).toBe('provider-error');
    if (response.status !== 'ok') {
      // Endpoint and credential detail must not reach the renderer.
      expect(response.message).not.toContain('internal.example');
      expect(response.message).not.toContain('sk-secret');
      expect(response.message).toContain('unaffected');
    }
  });

  it('leaves all security state untouched after a failed analysis', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));

    const before = {
      status: JSON.stringify(s.getStatus()),
      scans: JSON.stringify(s.getRecentActivity(50)),
      quarantine: JSON.stringify(s.getQuarantineList()),
      analytics: JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW)),
      actions: s.countActionEvents(),
    };

    const service = new AnalystService(realSource(s), new ThrowingProvider());
    await service.analyze({ scope: AnalystScope.PERIOD, range: TimeRange.ALL_TIME, incidentId: null, question: null });

    expect(JSON.stringify(s.getStatus())).toBe(before.status);
    expect(JSON.stringify(s.getRecentActivity(50))).toBe(before.scans);
    expect(JSON.stringify(s.getQuarantineList())).toBe(before.quarantine);
    expect(JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW))).toBe(before.analytics);
    expect(s.countActionEvents()).toBe(before.actions);
  });

  it('leaves all security state untouched after a SUCCESSFUL analysis', async () => {
    const m = maliciousScan({ quarantined: true });
    const s = await openStore();
    s.recordScan(m, quarantineFor(m));
    s.addWebEvent(webEvent());

    const before = {
      scans: JSON.stringify(s.getRecentActivity(50)),
      quarantine: JSON.stringify(s.getQuarantineList()),
      web: JSON.stringify(s.getRecentWebEvents(50)),
      analytics: JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW)),
      actions: s.countActionEvents(),
      settings: JSON.stringify(s.getSettings()),
    };

    const service = new AnalystService(realSource(s), new LocalAnalystProvider());
    const response = await service.analyze({
      scope: AnalystScope.INCIDENT,
      range: TimeRange.ALL_TIME,
      incidentId: m.id,
      question: 'Explain this incident.',
    });
    expect(response.status).toBe('ok');

    expect(JSON.stringify(s.getRecentActivity(50))).toBe(before.scans);
    expect(JSON.stringify(s.getQuarantineList())).toBe(before.quarantine);
    expect(JSON.stringify(s.getRecentWebEvents(50))).toBe(before.web);
    expect(JSON.stringify(buildAnalytics(s.getAnalyticsSource(), TimeRange.ALL_TIME, NOW))).toBe(before.analytics);
    expect(s.countActionEvents()).toBe(before.actions);
    expect(JSON.stringify(s.getSettings())).toBe(before.settings);
  });

  it('exposes no write method on the data source it is given', async () => {
    const s = await openStore();
    const source = realSource(s);
    expect(Object.keys(source).sort()).toEqual(['analytics', 'listIncidents', 'loadIncident']);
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

  it('reports its provider through status()', async () => {
    const s = await openStore();
    const info = new AnalystService(realSource(s), new LocalAnalystProvider()).status();
    expect(info.providerId).toBe('local-offline');
    expect(info.available).toBe(true);
    // No network field exists: there is nothing to disclose, because there is
    // no provider that could send anything anywhere.
    expect('usesNetwork' in info).toBe(false);
    expect(Object.keys(info).sort()).toEqual(['available', 'description', 'providerId', 'providerLabel']);
  });
});

// ---------------------------------------------------------------------------
// Phase 10 is local-only
// ---------------------------------------------------------------------------

describe('the analyst has exactly one provider, and it is local', () => {
  it('always produces the offline provider', () => {
    expect(createProvider().id).toBe('local-offline');
  });

  it('takes no configuration, so there is no key or switch to set', () => {
    // A provider factory that reads nothing cannot be pointed somewhere else.
    expect(createProvider.length).toBe(0);
  });

  it('is unaffected by any environment variable', () => {
    const before = { ...process.env };
    try {
      process.env.ATHOES_ANALYST_API_KEY = 'pretend-key';
      process.env.ATHOES_ANALYST_MODEL = 'pretend-model';
      process.env.ANTHROPIC_API_KEY = 'pretend-key';
      expect(createProvider().id).toBe('local-offline');
    } finally {
      process.env = before;
    }
  });

  it('works with an empty environment', () => {
    const before = process.env;
    try {
      process.env = {} as NodeJS.ProcessEnv;
      expect(createProvider().id).toBe('local-offline');
    } finally {
      process.env = before;
    }
  });

  it('produces a full analysis with no network available', async () => {
    // Nothing here can reach a network: the provider holds no client, no
    // endpoint and no key. A complete result proves the analyst is offline
    // by construction rather than by configuration.
    const s = await storeWith([maliciousScan()]);
    const response = await new AnalystService(realSource(s), createProvider()).analyze({
      scope: AnalystScope.INCIDENT,
      range: TimeRange.ALL_TIME,
      incidentId: 'm1',
      question: 'Explain this incident.',
    });

    expect(response.status).toBe('ok');
    if (response.status === 'ok') {
      expect(response.result.providerId).toBe('local-offline');
      expect(response.result.summary).toContain('invoice.pdf.exe');
      expect(response.result.observations.length).toBeGreaterThan(0);
    }
  });

  it('exposes no way for the renderer to choose a provider', () => {
    // The only renderer input is scope / range / incidentId / question.
    const r = validateRequest({
      scope: 'period',
      provider: 'external-provider',
      providerId: 'remote',
      model: 'some-model',
      apiKey: 'sk-test',
      endpoint: 'https://attacker.example',
      baseUrl: 'https://attacker.example',
      useNetwork: true,
    })!;
    expect(Object.keys(r).sort()).toEqual(['incidentId', 'question', 'range', 'scope']);
  });

  it('has no remote provider file on disk', () => {
    expect(existsSync(path.join(process.cwd(), 'desktop', 'analyst', 'providers', 'remote.ts'))).toBe(false);
  });

  it('ships exactly one provider implementation', () => {
    const dir = path.join(process.cwd(), 'desktop', 'analyst', 'providers');
    // types.ts is the interface; local.ts is the only implementation.
    expect(readdirSync(dir).sort()).toEqual(['local.ts', 'types.ts']);
  });
});

// ---------------------------------------------------------------------------
// Architectural guarantees
// ---------------------------------------------------------------------------

const ANALYST_DIR = path.join(process.cwd(), 'desktop', 'analyst');

/**
 * Every analyst source file.
 *
 * Phase 10 has no exceptions: there is no file permitted to use the network,
 * so every guard below applies to the whole layer rather than to a subset.
 * The list is checked against the directory itself, so a new file cannot be
 * added without also being covered.
 */
const OFFLINE_FILES = [
  'types.ts',
  'context.ts',
  'service.ts',
  'validate.ts',
  path.join('providers', 'types.ts'),
  path.join('providers', 'local.ts'),
];

/**
 * Strips comments before a source is inspected.
 *
 * These guards must test CODE, not prose. Without this, a file documenting
 * that it never calls addScanResult fails a guard asserting it never calls
 * addScanResult — the documentation and the rule it describes cannot both
 * exist otherwise.
 */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function readAnalyst(file: string): string {
  return stripComments(readFileSync(path.join(ANALYST_DIR, file), 'utf8'));
}

function readSource(...parts: string[]): string {
  return stripComments(readFileSync(path.join(process.cwd(), ...parts), 'utf8'));
}

describe('the analyst cannot reach security state', () => {
  it('never imports the Risk Engine or calls assessRisk', () => {
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      expect(/from\s+['"].*risk\/engine['"]/.test(src)).toBe(false);
      expect(/assessRisk\s*\(/.test(src)).toBe(false);
      expect(/levelForScore|CONFIRMED_WEIGHT|SCORE_BOUNDARIES/.test(src)).toBe(false);
    }
  });

  it('never defines a second quarantine-state derivation', () => {
    for (const file of OFFLINE_FILES) {
      expect(/function\s+deriveQuarantineState\s*\(/.test(readAnalyst(file))).toBe(false);
    }
  });

  it('never calls a mutating store method', () => {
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
      'DELETE FROM',
      'UPDATE ',
      'INSERT INTO',
    ];
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      for (const mutator of mutators) {
        expect(src.includes(mutator), `${file} must not contain ${mutator}`).toBe(false);
      }
    }
  });

  it('never touches the filesystem or executes anything', () => {
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      expect(/(?:from\s+['"](?:node:)?fs)|(?:require\(['"](?:node:)?fs)/.test(src)).toBe(false);
      expect(/child_process|execSync|spawn\(|exec\(|taskkill|netsh|advfirewall|powershell/i.test(src)).toBe(false);
      expect(/readFile|writeFile|unlink|rename|mkdir|rmdir/.test(src)).toBe(false);
    }
  });

  it('has no network access anywhere in the layer', () => {
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      expect(/\bfetch\s*\(/.test(src), `${file} must not call fetch`).toBe(false);
      expect(/XMLHttpRequest|WebSocket|EventSource/.test(src), `${file} must not open a connection`).toBe(false);
      expect(/from\s+['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]/.test(src), `${file} must not import a network module`).toBe(false);
      expect(/require\(['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]\)/.test(src), `${file} must not require a network module`).toBe(false);
      expect(/https?:\/\//.test(src), `${file} must not contain a URL`).toBe(false);
    }
  });

  it('covers every file that actually exists in the analyst layer', () => {
    // Stops a future file slipping past the guards above by simply not being
    // listed. Every .ts under desktop/analyst must appear in OFFLINE_FILES.
    const onDisk: string[] = [];
    for (const entry of readdirSync(ANALYST_DIR, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        for (const sub of readdirSync(path.join(ANALYST_DIR, entry.name))) {
          onDisk.push(path.join(entry.name, sub));
        }
      } else {
        onDisk.push(entry.name);
      }
    }
    expect(onDisk.filter((f) => f.endsWith('.ts')).sort()).toEqual([...OFFLINE_FILES].sort());
  });

  it('references no AI vendor, endpoint or API key', () => {
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      expect(/anthropic|openai|api[_-]?key|apiKey|bearer|x-api-key/i.test(src), `${file} must not reference a vendor or key`).toBe(false);
      expect(/ATHOES_ANALYST_API_KEY|ATHOES_ANALYST_MODEL/.test(src), `${file} must not read remote config`).toBe(false);
    }
  });

  it('reads no environment variable at all', () => {
    for (const file of OFFLINE_FILES) {
      expect(/process\.env/.test(readAnalyst(file)), `${file} must not read process.env`).toBe(false);
    }
    expect(/process\.env/.test(readSource('desktop', 'ipc', 'analystHandlers.ts'))).toBe(false);
  });

  it('never reads credentials, cookies or browser history', () => {
    for (const file of OFFLINE_FILES) {
      const src = readAnalyst(file);
      // The offline provider names these only to say they are unavailable.
      expect(/document\.cookie|localStorage|chrome\.cookies|chrome\.history|Login Data|\bkeytar\b/.test(src)).toBe(false);
    }
  });

  it('never carries quarantinePath into the analyst layer', () => {
    for (const file of OFFLINE_FILES) {
      expect(/\.quarantinePath/.test(readAnalyst(file))).toBe(false);
    }
  });

  it('defines no result field that could carry an action', () => {
    const src = readAnalyst('types.ts');
    for (const forbidden of [
      'executeAction',
      'quarantineAction',
      'deleteAction',
      'restoreAction',
      'changeRisk',
      'changeVerdict',
    ]) {
      expect(src.includes(`${forbidden}:`)).toBe(false);
    }
  });
});

describe('the renderer receives only the intended analyst API', () => {
  it('exposes exactly two analyst channels through preload', () => {
    const src = readSource('desktop', 'preload.ts');
    const channels = [...src.matchAll(/'(athoes:analyst-[a-z-]+)'/g)].map((m) => m[1]);
    expect([...new Set(channels)].sort()).toEqual(['athoes:analyst-analyze', 'athoes:analyst-status']);
  });

  it('exposes no provider, prompt or database access to the renderer', () => {
    const src = readSource('desktop', 'preload.ts');
    expect(/prompt|apiKey|model|provider|getDatabaseHandle|sqlite/i.test(src)).toBe(false);
  });

  it('adds no HTTP route for the analyst', () => {
    const src = readSource('desktop', 'api', 'server.ts');
    expect(/analyst/i.test(src)).toBe(false);
  });

  it('renders analyst output as escaped text only', () => {
    const src = readSource('renderer', 'components', 'Analyst.tsx');
    expect(src.includes('dangerouslySet' + 'InnerHTML')).toBe(false);
    expect(/eval\(|new Function|innerHTML\s*=/.test(src)).toBe(false);
    // No model-supplied value is ever used as a link or a script source.
    expect(/href=\{|src=\{/.test(src)).toBe(false);
  });
});

describe('the analyst runs only when asked', () => {
  it('is absent from the watcher, the risk engine, the scanners and URL assessment', () => {
    const files = [
      path.join('desktop', 'watcher', 'downloadsWatcher.ts'),
      path.join('desktop', 'risk', 'engine.ts'),
      path.join('desktop', 'scanner', 'urlScanner.ts'),
      path.join('desktop', 'scanner', 'riskEngine.ts'),
      path.join('desktop', 'intel', 'threatIntel.ts'),
      path.join('desktop', 'analytics', 'aggregate.ts'),
    ];
    for (const file of files) {
      const src = readSource(file);
      expect(/analyst/i.test(src), `${file} must not reference the analyst`).toBe(false);
    }
  });

  it('is wired into main.ts only as an IPC handler registration', () => {
    const src = readSource('desktop', 'main.ts');
    const mentions = src.split('\n').filter((line) => /[Aa]nalyst/.test(line));
    expect(mentions).toHaveLength(2);
    expect(mentions[0]).toContain('import');
    expect(mentions[1]).toContain('registerAnalystHandlers(ipcMain, localStore)');
  });
});
