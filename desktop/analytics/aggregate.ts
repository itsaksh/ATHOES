import { deriveQuarantineState } from '../incident/state';
import { IncidentState, ActionEventType, type ActionEvent } from '../incident/types';
import { RiskLevel } from '../risk/types';
import {
  ANALYTICS_LIMITS,
  TIME_RANGE_DAYS,
  TimeRange,
  type AnalyticsSnapshot,
  type CountBucket,
  type TrendPoint,
} from './types';
import type { ScanResult, QuarantineRecord } from '../scanner/types';
import type { WebEvent } from '../database/store';

/**
 * Security Analytics aggregation.
 *
 * PURE. Takes already-loaded records and returns tallies. No database, no
 * filesystem, no network, no clock beyond the `now` passed in — so the whole
 * layer is deterministic and testable in isolation.
 *
 * ── What analytics is NOT ────────────────────────────────────────────────
 * It never decides anything. There is no scoring here, no threshold, no
 * verdict. Every figure is a count of a decision some other subsystem
 * already made:
 *
 *   risk level        ← the Risk Engine, persisted at scan time (or replayed
 *                       over that same persisted evidence by withDerivedRisk)
 *   quarantine state  ← deriveQuarantineState, the one Phase 8 implementation
 *   detection reasons ← the ScanReason codes the scanners emitted
 *   web verdicts      ← assessUrl, persisted in web_events
 *
 * A row whose risk could not be established stays in its own `UNKNOWN`
 * bucket. It is never redistributed into CLEAN to make a chart look tidier.
 */

export interface AnalyticsInput {
  scans: readonly ScanResult[];
  quarantine: readonly QuarantineRecord[];
  actions: readonly ActionEvent[];
  webEvents: readonly WebEvent[];
  indicatorCount: number;
}

/** Local calendar day, so "Today" means the user's today rather than UTC's. */
function localDay(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'unknown';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Inclusive lower bound for a range, or null for all-time. */
export function rangeStart(range: TimeRange, now: Date): Date | null {
  const days = TIME_RANGE_DAYS[range];
  if (days === null) return null;
  const start = new Date(now);
  start.setHours(0, 0, 0, 0);
  // "Today" is day 0; a 7-day window includes today plus the previous six.
  start.setDate(start.getDate() - (days - 1));
  return start;
}

function withinRange(iso: string, since: Date | null): boolean {
  if (since === null) return true;
  const t = Date.parse(iso);
  // An unparseable timestamp is excluded from a bounded window rather than
  // silently treated as "now".
  return !Number.isNaN(t) && t >= since.getTime();
}

/** Counts by key, ordered by count then key so output never depends on input order. */
function tally(
  items: readonly string[],
  label: (key: string) => string,
  limit?: number,
): CountBucket[] {
  const counts = new Map<string, number>();
  for (const key of items) counts.set(key, (counts.get(key) ?? 0) + 1);
  const buckets = [...counts.entries()]
    .map(([key, count]) => ({ key, label: label(key), count }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
  return limit === undefined ? buckets : buckets.slice(0, limit);
}

/** Turns a rule code into something a non-specialist can read. */
function humanizeCode(code: string): string {
  return code
    .replace(/^web-/, '')
    .replace(/^pe-/, 'PE ')
    .replace(/^archive-/, 'Archive ')
    .replace(/-/g, ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
}

function extensionOf(fileName: string): string {
  const dot = fileName.lastIndexOf('.');
  if (dot <= 0 || dot === fileName.length - 1) return '(none)';
  const ext = fileName.slice(dot).toLowerCase();
  // A "extension" longer than this is not one; bucket it rather than letting
  // a hostile 200-character name become its own chart row.
  return ext.length > 12 ? '(other)' : ext;
}

const RISK_LABEL: Record<string, string> = {
  [RiskLevel.CLEAN]: 'Clean',
  [RiskLevel.LOW_RISK]: 'Low risk',
  [RiskLevel.SUSPICIOUS]: 'Suspicious',
  [RiskLevel.HIGH_RISK]: 'High risk',
  [RiskLevel.MALICIOUS]: 'Malicious',
  UNKNOWN: 'Unknown',
};

const STATE_LABEL: Record<string, string> = {
  [IncidentState.QUARANTINED]: 'Currently quarantined',
  [IncidentState.RESTORED]: 'Restored',
  [IncidentState.DELETED_FROM_QUARANTINE]: 'Deleted from quarantine',
  [IncidentState.QUARANTINE_RECORD_MISSING]: 'No longer quarantined',
  [IncidentState.NO_ACTION_TAKEN]: 'No action taken',
};

const ACTION_LABEL: Record<string, string> = {
  [ActionEventType.QUARANTINE_RESTORED]: 'Restored from quarantine',
  [ActionEventType.QUARANTINE_DELETED]: 'Deleted from quarantine',
  [ActionEventType.MANUAL_SCAN_REQUESTED]: 'Manual scan requested',
};

/** Evidence codes that indicate a local threat-intelligence hash match. */
const INTEL_FILE_CODES = new Set(['known-malicious-hash', 'threat-intel-suspicious-hash']);

/** Builds the full snapshot. Pure — `now` is injected so tests can pin it. */
export function buildAnalytics(
  input: AnalyticsInput,
  range: TimeRange = TimeRange.ALL_TIME,
  now: Date = new Date(),
): AnalyticsSnapshot {
  const since = rangeStart(range, now);

  const scans = input.scans.filter((s) => withinRange(s.scannedAt, since));
  const webEvents = input.webEvents.filter((w) => withinRange(w.occurredAt, since));
  const actions = input.actions.filter((a) => withinRange(a.occurredAt, since));

  // Index the related rows once. Every per-scan derivation below reads from
  // these maps, so the whole aggregation touches the database zero times.
  const quarantineByScan = new Map<string, QuarantineRecord>();
  for (const q of input.quarantine) {
    if (!quarantineByScan.has(q.scanId)) quarantineByScan.set(q.scanId, q);
  }
  const actionsBySubject = new Map<string, ActionEvent[]>();
  for (const a of input.actions) {
    const list = actionsBySubject.get(a.subjectId);
    if (list) list.push(a);
    else actionsBySubject.set(a.subjectId, [a]);
  }

  // ---- risk distribution -------------------------------------------------
  // Straight from each scan's risk level. A null means the derivation was
  // deliberately refused, and is reported as UNKNOWN rather than guessed.
  const riskKeys = scans.map((s) => s.riskLevel ?? 'UNKNOWN');
  const riskCounts = new Map<string, number>();
  for (const key of riskKeys) riskCounts.set(key, (riskCounts.get(key) ?? 0) + 1);

  const RISK_ORDER = [
    RiskLevel.CLEAN,
    RiskLevel.LOW_RISK,
    RiskLevel.SUSPICIOUS,
    RiskLevel.HIGH_RISK,
    RiskLevel.MALICIOUS,
    'UNKNOWN',
  ] as const;
  const riskDistribution = RISK_ORDER.map((level) => ({
    key: level,
    level: level as RiskLevel | 'UNKNOWN',
    label: RISK_LABEL[level],
    count: riskCounts.get(level) ?? 0,
  }));
  const riskCount = (level: string) => riskCounts.get(level) ?? 0;

  // ---- quarantine state --------------------------------------------------
  // The ONE Phase 8 derivation, called per scan against pre-loaded rows.
  // Actions are scoped to the scan's own subject, exactly as Phase 8 requires:
  // an action on a different scan of identical content is not this row's
  // history.
  const stateByScan = new Map<string, IncidentState>();
  for (const scan of scans) {
    const subjectActions = (actionsBySubject.get(scan.id) ?? []).filter((a) => a.subjectId === scan.id);
    stateByScan.set(scan.id, deriveQuarantineState(scan, quarantineByScan.get(scan.id) ?? null, subjectActions).state);
  }
  const stateCount = (state: IncidentState) =>
    [...stateByScan.values()].filter((s) => s === state).length;

  const quarantineDistribution = (
    [
      IncidentState.QUARANTINED,
      IncidentState.RESTORED,
      IncidentState.DELETED_FROM_QUARANTINE,
      IncidentState.QUARANTINE_RECORD_MISSING,
    ] as const
  ).map((state) => ({ key: state, state, label: STATE_LABEL[state], count: stateCount(state) }));

  // ---- detection reasons -------------------------------------------------
  // Deduplicated per scan: one file tripping the same rule several times is
  // one file with that finding, not several detections.
  const reasonCodes: string[] = [];
  for (const scan of scans) {
    for (const code of new Set(scan.reasons.map((r) => r.code))) reasonCodes.push(code);
  }
  for (const event of webEvents) {
    for (const code of new Set(event.reasons.map((r) => r.code))) reasonCodes.push(code);
  }

  // ---- file security -----------------------------------------------------
  const hasCode = (scan: ScanResult, prefix: string) => scan.reasons.some((r) => r.code.startsWith(prefix));
  const fileSecurity = {
    extensions: tally(scans.map((s) => extensionOf(s.fileName)), (k) => k, ANALYTICS_LIMITS.extensions),
    archiveDetections: scans.filter((s) => hasCode(s, 'archive-')).length,
    scriptDetections: scans.filter((s) => s.reasons.some((r) => r.code === 'suspicious-script-pattern')).length,
    peDetections: scans.filter((s) => hasCode(s, 'pe-')).length,
    hashMatches: scans.filter((s) => s.reasons.some((r) => INTEL_FILE_CODES.has(r.code))).length,
  };

  // ---- web security ------------------------------------------------------
  const webRuleCodes: string[] = [];
  for (const event of webEvents) {
    for (const code of new Set(event.reasons.map((r) => r.code))) webRuleCodes.push(code);
  }
  const webSecurity = {
    byRule: tally(webRuleCodes, humanizeCode, ANALYTICS_LIMITS.webRules),
    byAction: tally(webEvents.map((w) => w.action), (k) => humanizeCode(k)),
    topHostnames: tally(webEvents.map((w) => w.hostname), (k) => k, ANALYTICS_LIMITS.hostnames),
  };

  // ---- trends ------------------------------------------------------------
  const days = new Map<string, TrendPoint>();
  const touch = (date: string): TrendPoint => {
    let point = days.get(date);
    if (!point) {
      point = { date, scans: 0, threats: 0, malicious: 0, quarantineEvents: 0, webEvents: 0 };
      days.set(date, point);
    }
    return point;
  };
  for (const scan of scans) {
    const point = touch(localDay(scan.scannedAt));
    point.scans++;
    if (scan.riskLevel && scan.riskLevel !== RiskLevel.CLEAN && scan.riskLevel !== RiskLevel.LOW_RISK) {
      point.threats++;
    }
    if (scan.riskLevel === RiskLevel.MALICIOUS) point.malicious++;
  }
  for (const record of input.quarantine) {
    if (!withinRange(record.quarantinedAt, since)) continue;
    touch(localDay(record.quarantinedAt)).quarantineEvents++;
  }
  for (const event of webEvents) touch(localDay(event.occurredAt)).webEvents++;

  const trends = [...days.values()]
    .filter((p) => p.date !== 'unknown')
    .sort((a, b) => a.date.localeCompare(b.date))
    .slice(-ANALYTICS_LIMITS.trendDays);

  // ---- notes -------------------------------------------------------------
  const notes: string[] = [];
  if (riskCount('UNKNOWN') > 0) {
    notes.push(
      `${riskCount('UNKNOWN')} scan(s) have no established risk level. Their stored evidence contradicts the verdict recorded at scan time, so ATHOES reports them as unknown rather than guessing.`,
    );
  }
  const missing = stateCount(IncidentState.QUARANTINE_RECORD_MISSING);
  if (missing > 0) {
    notes.push(
      `${missing} file(s) were quarantined at some point but their quarantine record no longer exists and no action was recorded. They are not currently in quarantine.`,
    );
  }
  notes.push(
    'These figures cover the security history ATHOES still retains — the most recent 500 scans, 500 web events and 2000 recorded actions. Older activity has been pruned and cannot be counted.',
  );

  return {
    range,
    generatedAt: now.toISOString(),
    since: since ? since.toISOString() : null,

    overview: {
      totalScans: scans.length,
      clean: riskCount(RiskLevel.CLEAN),
      lowRisk: riskCount(RiskLevel.LOW_RISK),
      suspicious: riskCount(RiskLevel.SUSPICIOUS),
      highRisk: riskCount(RiskLevel.HIGH_RISK),
      malicious: riskCount(RiskLevel.MALICIOUS),
      unknownRisk: riskCount('UNKNOWN'),

      currentlyQuarantined: stateCount(IncidentState.QUARANTINED),
      restored: stateCount(IncidentState.RESTORED),
      deletedFromQuarantine: stateCount(IncidentState.DELETED_FROM_QUARANTINE),
      quarantineRecordMissing: missing,

      totalWebEvents: webEvents.length,
      suspiciousWebEvents: webEvents.filter((w) => w.riskLevel === RiskLevel.SUSPICIOUS).length,
      maliciousWebEvents: webEvents.filter((w) => w.riskLevel === RiskLevel.MALICIOUS).length,

      threatIntelFileMatches: fileSecurity.hashMatches,
      threatIntelWebMatches: webEvents.filter((w) => w.intelMatched).length,
      loadedIndicators: input.indicatorCount,
    },

    riskDistribution,
    quarantineDistribution,
    trends,
    detectionReasons: tally(reasonCodes, humanizeCode, ANALYTICS_LIMITS.detectionReasons),
    fileSecurity,
    webSecurity,
    actionActivity: tally(actions.map((a) => a.action), (k) => ACTION_LABEL[k] ?? humanizeCode(k)),

    quarantine: {
      currentlyQuarantined: stateCount(IncidentState.QUARANTINED),
      restored: stateCount(IncidentState.RESTORED),
      deletedFromQuarantine: stateCount(IncidentState.DELETED_FROM_QUARANTINE),
      recordMissing: missing,
      // Every scan that ever resulted in quarantine, whatever became of it
      // since. This is the ONE place scans.quarantined is read, and it is
      // read as what it actually is — history, explicitly labelled as such —
      // never as a claim about the present.
      historicalQuarantineEvents: scans.filter((s) => s.quarantined).length,
    },
    notes,
  };
}
