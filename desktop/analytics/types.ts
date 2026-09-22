import type { RiskLevel } from '../risk/types';
import type { IncidentState } from '../incident/types';

/**
 * Security Analytics type vocabulary.
 *
 * Analytics READS existing security decisions and counts them. It never
 * decides anything: no risk is scored here, no verdict is reached, no
 * threshold is applied. Every number below is a tally of a decision some
 * other subsystem already made and persisted.
 */

/** Bounded time windows the UI offers. */
export const TimeRange = {
  TODAY: 'today',
  LAST_7_DAYS: 'last-7-days',
  LAST_30_DAYS: 'last-30-days',
  ALL_TIME: 'all-time',
} as const;
export type TimeRange = (typeof TimeRange)[keyof typeof TimeRange];

export const TIME_RANGE_DAYS: Readonly<Record<TimeRange, number | null>> = Object.freeze({
  [TimeRange.TODAY]: 1,
  [TimeRange.LAST_7_DAYS]: 7,
  [TimeRange.LAST_30_DAYS]: 30,
  [TimeRange.ALL_TIME]: null,
});

/** A single labelled tally. */
export interface CountBucket {
  key: string;
  label: string;
  count: number;
}

/** One day of activity. Dates are ISO calendar days in the machine's local zone. */
export interface TrendPoint {
  date: string;
  scans: number;
  threats: number;
  malicious: number;
  quarantineEvents: number;
  webEvents: number;
}

export interface OverviewMetrics {
  totalScans: number;
  clean: number;
  lowRisk: number;
  suspicious: number;
  highRisk: number;
  malicious: number;
  /**
   * Scans whose risk could not be established — legacy rows whose stored
   * evidence contradicts their recorded verdict, so the Risk Engine's replay
   * is refused rather than trusted. Counted honestly, never redistributed
   * into the other buckets.
   */
  unknownRisk: number;

  /** Derived through deriveQuarantineState, never from scans.quarantined. */
  currentlyQuarantined: number;
  restored: number;
  deletedFromQuarantine: number;
  quarantineRecordMissing: number;

  totalWebEvents: number;
  suspiciousWebEvents: number;
  maliciousWebEvents: number;

  /** Scans whose evidence includes a local threat-intelligence hash match. */
  threatIntelFileMatches: number;
  /** Web events the assessment recorded as matching a local domain indicator. */
  threatIntelWebMatches: number;
  /** Indicators currently loaded in the local database. */
  loadedIndicators: number;
}

export interface FileSecurityMetrics {
  /** Extension distribution, most common first. Extensions only — never paths. */
  extensions: CountBucket[];
  archiveDetections: number;
  scriptDetections: number;
  peDetections: number;
  hashMatches: number;
}

export interface WebSecurityMetrics {
  byRule: CountBucket[];
  byAction: CountBucket[];
  /**
   * Hostname frequency. Hostnames are already the ONLY site identifier
   * ATHOES persists (Phase 5 stores no paths, query strings or fragments),
   * so this exposes nothing new.
   */
  topHostnames: CountBucket[];
}

export interface QuarantineMetrics {
  currentlyQuarantined: number;
  restored: number;
  deletedFromQuarantine: number;
  recordMissing: number;
  /** Every scan that ever resulted in quarantine, current state aside. */
  historicalQuarantineEvents: number;
}

export interface AnalyticsSnapshot {
  range: TimeRange;
  generatedAt: string;
  /** Inclusive lower bound applied, or null for all-time. */
  since: string | null;

  overview: OverviewMetrics;
  riskDistribution: (CountBucket & { level: RiskLevel | 'UNKNOWN' })[];
  quarantineDistribution: (CountBucket & { state: IncidentState })[];
  quarantine: QuarantineMetrics;
  trends: TrendPoint[];
  detectionReasons: CountBucket[];
  fileSecurity: FileSecurityMetrics;
  webSecurity: WebSecurityMetrics;
  actionActivity: CountBucket[];

  /**
   * Plain-language caveats about what these numbers can and cannot say —
   * retention limits, legacy gaps. Shown in the UI so a figure is never read
   * as more complete than it is.
   */
  notes: string[];
}

/** Server-side caps so one call can never return an unbounded payload. */
export const ANALYTICS_LIMITS = Object.freeze({
  trendDays: 30,
  detectionReasons: 12,
  extensions: 10,
  webRules: 10,
  hostnames: 10,
});
