import type { RiskLevel } from '../risk/types';
import type { CountBucket, TrendPoint } from '../analytics/types';
import { TimeRange } from '../analytics/types';

/**
 * Type vocabulary for Security Reports.
 *
 * ── A report DESCRIBES; it never DECIDES ─────────────────────────────────
 * Every figure in a report is copied from a decision some other subsystem
 * already made and persisted: risk levels from the Risk Engine, quarantine
 * state from the one Phase 8 derivation, counts from the Phase 9 analytics
 * snapshot. Nothing here scores, classifies, weights or ranks by anything it
 * invented.
 *
 * That rule is enforced by the shape of the types, not just by convention.
 * Note in particular what ReportFinding does NOT have: a severity of its own.
 * It carries the Risk Engine's level verbatim or it carries null. There is no
 * field a report could populate to assert that something is dangerous.
 *
 * ── A report is derived, never stored ────────────────────────────────────
 * There is no reports table, no migration and no persisted report. A report
 * is a read-time projection over records that already exist, rebuilt on
 * demand — which also means an exported report can never disagree with what
 * the app currently shows.
 */

/** The five report types. A closed set: the renderer cannot invent one. */
export const ReportType = {
  SECURITY_OVERVIEW: 'security-overview',
  THREAT_ACTIVITY: 'threat-activity',
  QUARANTINE_ACTIVITY: 'quarantine-activity',
  WEB_PROTECTION: 'web-protection',
  INCIDENT_SUMMARY: 'incident-summary',
} as const;
export type ReportType = (typeof ReportType)[keyof typeof ReportType];

/**
 * Export formats. Deliberately only two, and both are inert text.
 *
 * HTML is excluded on purpose: an exported report embeds file names chosen by
 * whoever made the file, and an .html file opens in a browser, so a single
 * escaping mistake would become script execution on the user's machine.
 * Markdown and JSON are read as data by the tools that open them.
 */
export const ReportFormat = {
  JSON: 'json',
  MARKDOWN: 'markdown',
} as const;
export type ReportFormat = (typeof ReportFormat)[keyof typeof ReportFormat];

/** A single headline number. `tone` is presentational only. */
export interface ReportMetric {
  label: string;
  value: number | string;
  tone: 'danger' | 'warning' | null;
}

/**
 * Observation kinds.
 *
 * A closed set of things a report is allowed to point out, each of which is a
 * PRESENCE STATEMENT over already-classified data — "the Risk Engine assessed
 * N items malicious", never "this looks dangerous". The permitted predicates
 * are `count > 0`, `state === X` and `riskLevel === Y`. Weighting, combining
 * signals, and magnitude thresholds are all absent by design: that would be a
 * second scoring system.
 */
export const FindingKind = {
  MALICIOUS_PRESENT: 'malicious-present',
  HIGH_RISK_PRESENT: 'high-risk-present',
  SUSPICIOUS_PRESENT: 'suspicious-present',
  UNKNOWN_RISK: 'unknown-risk',
  CURRENTLY_QUARANTINED: 'currently-quarantined',
  RESTORED_THREAT: 'restored-threat',
  DELETED_FROM_QUARANTINE: 'deleted-from-quarantine',
  QUARANTINE_RECORD_MISSING: 'quarantine-record-missing',
  INTEL_FILE_MATCH: 'intel-file-match',
  INTEL_WEB_MATCH: 'intel-web-match',
  WEB_BLOCKED: 'web-blocked',
  WEB_WARNED: 'web-warned',
  RECORDED_ACTIONS: 'recorded-actions',
  NOTHING_RECORDED: 'nothing-recorded',
  NOTHING_ABOVE_LOW_RISK: 'nothing-above-low-risk',
} as const;
export type FindingKind = (typeof FindingKind)[keyof typeof FindingKind];

/**
 * One observation.
 *
 * `riskLevel` is the Risk Engine's own classification of the records being
 * described, copied verbatim, or null where no single level applies. A report
 * never derives it.
 */
export interface ReportFinding {
  kind: FindingKind;
  text: string;
  riskLevel: RiskLevel | 'UNKNOWN' | null;
  count: number | null;
}

/**
 * A renderable section.
 *
 * A closed union, so the renderer has exactly one component per kind and can
 * never be handed arbitrary markup or an unknown shape to interpret. Table
 * rows are plain strings, already sanitized — no objects leak through.
 */
export type ReportSection =
  | { id: string; kind: 'metrics'; heading: string; note: string | null; metrics: ReportMetric[] }
  | { id: string; kind: 'bars'; heading: string; note: string | null; buckets: CountBucket[]; emptyText: string }
  | {
      id: string;
      kind: 'risk-bars';
      heading: string;
      note: string | null;
      buckets: (CountBucket & { level: RiskLevel | 'UNKNOWN' })[];
    }
  | { id: string; kind: 'trend'; heading: string; note: string | null; points: TrendPoint[] }
  | {
      id: string;
      kind: 'table';
      heading: string;
      note: string | null;
      columns: string[];
      rows: string[][];
      emptyText: string;
    }
  | { id: string; kind: 'notes'; heading: string; note: string | null; items: string[] };

export interface Report {
  type: ReportType;
  range: TimeRange;
  generatedAt: string;
  /** Inclusive lower bound applied, or null for all-time. */
  since: string | null;
  title: string;
  subtitle: string;

  metrics: ReportMetric[];
  findings: ReportFinding[];
  sections: ReportSection[];

  /**
   * What these numbers cannot say — retention caps, legacy gaps, and the
   * limits of what ATHOES collects at all. Carried from the Phase 9 snapshot
   * and extended per report type, so a figure is never read as more complete
   * than it is.
   */
  limitations: string[];
}

/** Human labels for the report picker and for exported headings. */
export const REPORT_TITLES: Readonly<Record<ReportType, string>> = Object.freeze({
  [ReportType.SECURITY_OVERVIEW]: 'Security Overview',
  [ReportType.THREAT_ACTIVITY]: 'Threat Activity',
  [ReportType.QUARANTINE_ACTIVITY]: 'Quarantine Activity',
  [ReportType.WEB_PROTECTION]: 'Web Protection',
  [ReportType.INCIDENT_SUMMARY]: 'Incident Summary',
});

export const RANGE_LABELS: Readonly<Record<TimeRange, string>> = Object.freeze({
  [TimeRange.TODAY]: 'Today',
  [TimeRange.LAST_7_DAYS]: 'Last 7 days',
  [TimeRange.LAST_30_DAYS]: 'Last 30 days',
  [TimeRange.ALL_TIME]: 'All time',
});

/** Caps, so one report can never return or write an unbounded payload. */
export const REPORT_LIMITS = Object.freeze({
  findings: 12,
  tableRows: 25,
  incidents: 50,
  actions: 25,
  /** Characters in any single sanitized cell. */
  cellText: 120,
  /** Hard ceiling on a rendered export. */
  exportBytes: 1000000,
});

/** The result of an export attempt. Never carries a filesystem path. */
export type ExportResult =
  | { status: 'saved'; fileName: string; bytes: number }
  | { status: 'cancelled' }
  | { status: 'error'; message: string };

export { TimeRange };
