import {
  ANALYST_LIMITS,
  AnalystScope,
  type AnalystContext,
  type AnalystEvidenceItem,
  type AnalystPeriodSummary,
  type AnalystSubject,
} from './types';
import { IncidentObjectType, type IncidentDetail, type IncidentSummary } from '../incident/types';
import { TimeRange, type AnalyticsSnapshot } from '../analytics/types';

/**
 * The Analyst Context Builder.
 *
 * This is the boundary. Everything the AI ever sees passes through here, and
 * nothing reaches it any other way: providers are handed an AnalystContext
 * and have no store, no database handle, no incident loader and no
 * filesystem.
 *
 * PURE. It takes records other phases already built — Phase 7 incident
 * projections and the Phase 9 analytics snapshot — and reshapes them. It
 * queries nothing, derives no risk, and derives no quarantine state: doing
 * either would make this a second engine, which is exactly what Phase 10 is
 * not allowed to be.
 *
 * ── What is deliberately dropped ─────────────────────────────────────────
 *   filePath            display-only in Phase 7; the analyst has no use for it
 *   quarantinePath      never leaves the main process at all, in any phase
 *   full sha256         reduced to a short prefix; enough to name a record
 *   URL paths / queries / fragments   never persisted (Phase 5), so never here
 *
 * What is kept is what the user is already shown in the Safety Center and
 * Investigation views: file names, hostnames, rule descriptions, risk levels
 * and timestamps.
 */

/** Characters that can forge structure in a prompt or a terminal. */
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/g;
/** Bidirectional overrides: invisible, and able to reorder displayed text. */
const BIDI_CHARS = /[\u202A-\u202E\u2066-\u2069]/g;
/** Windows absolute paths and UNC shares, in case any message ever embeds one. */
const PATH_LIKE = /(?:[A-Za-z]:[\\/]|\\\\)[^\s"']*/g;

/**
 * Normalizes one untrusted string.
 *
 * Every string in a context originates from attacker-controlled data — a
 * downloaded file's name, a hostname, an archive entry. Each is stripped of
 * control and bidi characters, has any path-shaped substring removed, is
 * collapsed to single spaces and is truncated.
 *
 * This is defence in depth, not the primary defence: the renderer escapes
 * text anyway and no provider output is ever executed. It matters because
 * these strings may be serialized into a prompt, where a newline or a
 * fake heading is the injection primitive.
 */
export function sanitizeText(value: unknown, max: number = ANALYST_LIMITS.text): string {
  if (typeof value !== 'string') return '';
  const cleaned = value
    .replace(CONTROL_CHARS, ' ')
    .replace(BIDI_CHARS, '')
    .replace(PATH_LIKE, '[path removed]')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}

/** Short, stable handle for a digest. Never the full value. */
function shortHash(sha256: string | undefined): string | null {
  if (typeof sha256 !== 'string' || sha256.length < 12) return null;
  return sha256.slice(0, 12);
}

function toEvidence(detail: IncidentDetail, subjectRef: string): AnalystEvidenceItem[] {
  return detail.evidence.slice(0, ANALYST_LIMITS.evidencePerSubject).map((item, index) => ({
    // Context-local handle, scoped to its subject. The subject prefix is not
    // decoration: a period context holds several subjects, and a bare "E1"
    // would name a different piece of evidence on each of them. A citation
    // has to identify exactly one record or it is not traceable at all.
    //
    // The real rule code travels alongside it, so S2-E3 remains resolvable
    // back to an actual persisted reason.
    ref: `${subjectRef}-E${index + 1}`,
    ruleCode: sanitizeText(item.id, 80),
    source: sanitizeText(item.source, 40),
    strength: sanitizeText(item.strength, 40),
    description: sanitizeText(item.message),
    subject: sanitizeText(item.subject, 120),
  }));
}

/** Projects a Phase 7 incident into the analyst's sanitized view. */
export function toSubject(detail: IncidentDetail, ref: string): AnalystSubject {
  return {
    ref,
    recordId: detail.id,
    type: detail.objectType === IncidentObjectType.WEB ? 'web' : 'file',
    name: sanitizeText(detail.primary.title, 120),
    occurredAt: detail.occurredAt,
    // Taken verbatim. A null risk level means Phase 7 deliberately refused to
    // assess it, and is reported as UNKNOWN rather than quietly becoming CLEAN.
    riskLevel: detail.riskLevel ?? 'UNKNOWN',
    riskScore: detail.riskScore,
    confidence: detail.confidence,
    quarantineState: detail.objectType === IncidentObjectType.FILE ? detail.state : null,
    quarantineStateDescription:
      detail.objectType === IncidentObjectType.FILE ? sanitizeText(detail.stateDescription) : null,
    sha256Prefix: shortHash(detail.primary.sha256),
    scheme: detail.primary.scheme ? sanitizeText(detail.primary.scheme, 16) : null,
    intelMatched: detail.evidence.some((e) => e.source === 'hash' || e.id.includes('intel')),
    evidence: toEvidence(detail, ref),
    timeline: detail.timeline.slice(0, ANALYST_LIMITS.timelinePerSubject).map((event) => ({
      at: event.occurredAt,
      description: sanitizeText(event.description),
      recorded: event.recorded,
    })),
  };
}

/** Projects a cheap Phase 7 summary — no evidence was loaded for it. */
export function summaryToSubject(summary: IncidentSummary, ref: string): AnalystSubject {
  return {
    ref,
    recordId: summary.id,
    type: summary.objectType === IncidentObjectType.WEB ? 'web' : 'file',
    name: sanitizeText(summary.title, 120),
    occurredAt: summary.occurredAt,
    riskLevel: summary.riskLevel ?? 'UNKNOWN',
    riskScore: summary.riskScore,
    confidence: summary.confidence,
    quarantineState: summary.state,
    quarantineStateDescription: null,
    sha256Prefix: shortHash(summary.sha256),
    scheme: null,
    intelMatched: false,
    evidence: [],
    timeline: [],
  };
}

/**
 * Statements of what ATHOES does not know.
 *
 * Handed to the provider on purpose. A model asked "did this file steal my
 * passwords?" should find the absence of that data stated in its input rather
 * than be left to fill the gap itself — this is the main structural defence
 * against a confident-sounding invention.
 */
function limitationsFor(scope: AnalystScope): string[] {
  const shared = [
    'ATHOES never executes scanned files, so no behavioural or runtime evidence exists.',
    'ATHOES does not monitor processes, network connections or system changes made by a file.',
    'ATHOES does not read browser history, cookies, passwords, form data or page contents.',
    'ATHOES records hostnames and schemes for web events only — never full URLs, paths or query strings.',
    'ATHOES does not upload files or hashes to any cloud scanning service.',
    'A clean result means nothing ATHOES checks for was found. It is not a guarantee the file is safe.',
  ];
  if (scope === AnalystScope.INCIDENT) {
    shared.push(
      'ATHOES does not record where a file came from, so the origin of a download cannot be established from its evidence.',
    );
  }
  return shared;
}

/** Lifts the Phase 9 snapshot's numbers. Recomputes nothing. */
function toPeriodSummary(snapshot: AnalyticsSnapshot): AnalystPeriodSummary {
  const o = snapshot.overview;
  return {
    totalScans: o.totalScans,
    clean: o.clean,
    lowRisk: o.lowRisk,
    suspicious: o.suspicious,
    highRisk: o.highRisk,
    malicious: o.malicious,
    unknownRisk: o.unknownRisk,
    currentlyQuarantined: o.currentlyQuarantined,
    restored: o.restored,
    deletedFromQuarantine: o.deletedFromQuarantine,
    quarantineRecordMissing: o.quarantineRecordMissing,
    totalWebEvents: o.totalWebEvents,
    suspiciousWebEvents: o.suspiciousWebEvents,
    maliciousWebEvents: o.maliciousWebEvents,
    threatIntelFileMatches: o.threatIntelFileMatches,
    threatIntelWebMatches: o.threatIntelWebMatches,
    topDetections: snapshot.detectionReasons
      .slice(0, ANALYST_LIMITS.listItems)
      .map((b) => ({ label: sanitizeText(b.label, 80), count: b.count })),
    topHostnames: snapshot.webSecurity.topHostnames
      .slice(0, ANALYST_LIMITS.listItems)
      .map((b) => ({ label: sanitizeText(b.label, 80), count: b.count })),
    busiestDays: snapshot.trends
      .filter((t) => t.scans > 0 || t.webEvents > 0)
      .sort((a, b) => b.scans + b.threats - (a.scans + a.threats) || a.date.localeCompare(b.date))
      .slice(0, ANALYST_LIMITS.listItems)
      .map((t) => ({ date: t.date, scans: t.scans, threats: t.threats })),
  };
}

/** Builds the context for one incident. Pure. */
export function buildIncidentContext(detail: IncidentDetail, now: Date = new Date()): AnalystContext {
  return {
    scope: AnalystScope.INCIDENT,
    range: TimeRange.ALL_TIME,
    generatedAt: now.toISOString(),
    since: null,
    focus: toSubject(detail, 'S1'),
    subjects: [],
    period: null,
    notes: detail.hasMissingRecords
      ? ['Some records referenced by this incident no longer exist, so the history shown is incomplete.']
      : [],
    limitations: limitationsFor(AnalystScope.INCIDENT),
  };
}

/**
 * Builds the context for a time window. Pure.
 *
 * `detailed` carries full evidence for the few most notable subjects;
 * `summaries` names the rest without loading their evidence. Both are capped,
 * so the context stays bounded no matter how much history exists.
 */
export function buildPeriodContext(
  snapshot: AnalyticsSnapshot,
  detailed: readonly IncidentDetail[],
  summaries: readonly IncidentSummary[],
  now: Date = new Date(),
): AnalystContext {
  const subjects: AnalystSubject[] = [];
  const seen = new Set<string>();

  for (const detail of detailed) {
    if (subjects.length >= ANALYST_LIMITS.periodSubjects) break;
    if (seen.has(detail.id)) continue;
    seen.add(detail.id);
    subjects.push(toSubject(detail, `S${subjects.length + 1}`));
  }

  for (const summary of summaries) {
    if (subjects.length >= ANALYST_LIMITS.periodSubjects) break;
    if (seen.has(summary.id)) continue;
    seen.add(summary.id);
    subjects.push(summaryToSubject(summary, `S${subjects.length + 1}`));
  }

  return {
    scope: AnalystScope.PERIOD,
    range: snapshot.range,
    generatedAt: now.toISOString(),
    since: snapshot.since,
    focus: null,
    subjects,
    period: toPeriodSummary(snapshot),
    // Phase 9's own caveats, carried over verbatim so the analyst inherits
    // the same honesty about retention limits rather than restating them.
    notes: snapshot.notes.map((n) => sanitizeText(n, 400)),
    limitations: limitationsFor(AnalystScope.PERIOD),
  };
}

/**
 * Byte size of the serialized context.
 *
 * Checked before any provider call so a context can never grow past the
 * declared cap, however much history has accumulated.
 */
export function contextSize(context: AnalystContext): number {
  return Buffer.byteLength(JSON.stringify(context), 'utf8');
}
