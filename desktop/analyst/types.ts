import type { Confidence, RiskLevel } from '../risk/types';
import type { IncidentState } from '../incident/types';
import { TimeRange } from '../analytics/types';

/**
 * Type vocabulary for the AI Security Analyst.
 *
 * ── Where this layer sits ────────────────────────────────────────────────
 * ABOVE the deterministic security architecture, never inside it:
 *
 *   scanners -> Risk Engine -> persisted evidence -> analyst context -> AI
 *
 * The analyst EXPLAINS decisions that have already been made and persisted.
 * It never makes one. There is deliberately no type in this file that can
 * carry a risk level the analyst produced, a verdict it reached, or an action
 * it wants taken — the vocabulary itself makes those statements unspeakable.
 *
 * ── Why the result is structured rather than free text ───────────────────
 * Model output is UNTRUSTED. A structured result with a closed set of fields
 * means the renderer can only ever display text in known slots; there is no
 * field a model could populate to make the UI execute, navigate, mutate, or
 * render anything as markup.
 */

/** What an analysis is about. Closed set — the renderer cannot invent a scope. */
export const AnalystScope = {
  /** A summary across a time window, built from Phase 9 analytics. */
  PERIOD: 'period',
  /** One incident, built from the Phase 7 incident projection. */
  INCIDENT: 'incident',
} as const;
export type AnalystScope = (typeof AnalystScope)[keyof typeof AnalystScope];

/**
 * The fact / interpretation / unknown model.
 *
 * Keeping these as three distinct kinds — rather than one prose blob — is
 * what stops an inference being read as a finding. A statement ATHOES cannot
 * support is required to be UNKNOWN; it is never allowed to be promoted.
 */
export const StatementKind = {
  /** Directly supported by a persisted ATHOES record. */
  OBSERVED: 'observed',
  /** Reasoning over observed evidence. Explicitly labelled as reasoning. */
  INTERPRETATION: 'interpretation',
  /** Something ATHOES did not collect. Never converted into a fact. */
  UNKNOWN: 'unknown',
} as const;
export type StatementKind = (typeof StatementKind)[keyof typeof StatementKind];

export interface AnalystStatement {
  kind: StatementKind;
  text: string;
  /** Refs into the context's own evidence list. Never invented identifiers. */
  evidenceRefs: string[];
}

/**
 * One piece of evidence, as the analyst sees it.
 *
 * `ref` is a context-local handle (E1, E2, ...) assigned deterministically
 * when the context is built. `ruleCode` is the real, existing ScanReason code
 * so every statement remains traceable back to an actual ATHOES record — no
 * second identifier space, no new database.
 */
export interface AnalystEvidenceItem {
  ref: string;
  ruleCode: string;
  source: string;
  strength: string;
  description: string;
  /** File name or archive entry the rule fired against. Never a path. */
  subject: string;
}

export interface AnalystTimelineEntry {
  at: string;
  description: string;
  /** False when reconstructed from a row rather than read from the action log. */
  recorded: boolean;
}

/**
 * The object under analysis.
 *
 * Note what is absent and stays absent: `filePath`, `quarantinePath`, full
 * URLs, URL paths, query strings and fragments. `sha256Prefix` is a short
 * prefix rather than the full digest — enough to identify the record in the
 * UI, no more than is needed to talk about it.
 */
export interface AnalystSubject {
  ref: string;
  /** The real scan id or web event id, so the UI can open the incident. */
  recordId: string;
  type: 'file' | 'web';
  /** File name, or hostname for a web subject. */
  name: string;
  occurredAt: string;
  riskLevel: RiskLevel | 'UNKNOWN';
  riskScore: number | null;
  confidence: Confidence | null;
  /** Derived through the one Phase 8 implementation. Null for web subjects. */
  quarantineState: IncidentState | null;
  quarantineStateDescription: string | null;
  sha256Prefix: string | null;
  scheme: string | null;
  intelMatched: boolean;
  evidence: AnalystEvidenceItem[];
  timeline: AnalystTimelineEntry[];
}

/** Bounded counts lifted from the Phase 9 snapshot. Recomputes nothing. */
export interface AnalystPeriodSummary {
  totalScans: number;
  clean: number;
  lowRisk: number;
  suspicious: number;
  highRisk: number;
  malicious: number;
  unknownRisk: number;
  currentlyQuarantined: number;
  restored: number;
  deletedFromQuarantine: number;
  quarantineRecordMissing: number;
  totalWebEvents: number;
  suspiciousWebEvents: number;
  maliciousWebEvents: number;
  threatIntelFileMatches: number;
  threatIntelWebMatches: number;
  /** Most frequent detection rules in the window, already humanized. */
  topDetections: { label: string; count: number }[];
  /** Hostnames only — the Phase 5 privacy model, unchanged. */
  topHostnames: { label: string; count: number }[];
  busiestDays: { date: string; scans: number; threats: number }[];
}

/**
 * The sanitized structure handed to a provider. This is the ONLY thing an
 * analyst provider ever sees — it has no store, no database handle, no
 * filesystem and no incident loader.
 */
export interface AnalystContext {
  scope: AnalystScope;
  range: TimeRange;
  generatedAt: string;
  /** Inclusive lower bound applied, or null for all-time. */
  since: string | null;
  /** Present for INCIDENT scope. */
  focus: AnalystSubject | null;
  /** Bounded sample of notable subjects for PERIOD scope. */
  subjects: AnalystSubject[];
  period: AnalystPeriodSummary | null;
  /** Retention and coverage caveats carried over from Phase 9. */
  notes: string[];
  /**
   * Explicit statements of what ATHOES did NOT collect.
   *
   * Supplied to the provider deliberately: a model asked "did this file
   * contact a server?" should have the absence of that data stated in its
   * input, rather than being left to fill the silence itself.
   */
  limitations: string[];
}

/**
 * Something worth a human's attention.
 *
 * Informational ONLY. There is no execute, quarantine, restore, delete,
 * changeRisk or changeVerdict field, and no field whose value is interpreted
 * as an action. `subjectRef` merely points the UI at a record the user can
 * open themselves.
 */
export interface AnalystRecommendation {
  title: string;
  reason: string;
  subjectRef: string | null;
}

export interface AnalystResult {
  providerId: string;
  providerLabel: string;
  generatedAt: string;
  scope: AnalystScope;
  range: TimeRange;
  /** Echoed back sanitized, so the UI shows what was actually asked. */
  question: string | null;

  summary: string;
  observations: AnalystStatement[];
  keyEvidence: AnalystEvidenceItem[];
  timelineSummary: string[];
  interpretations: AnalystStatement[];
  uncertainties: AnalystStatement[];
  recommendedReview: AnalystRecommendation[];

  /** Always present, always shown. The analyst decides nothing. */
  disclaimer: string;
}

/**
 * Every way an analysis can end.
 *
 * A failure is a VALUE, not an exception: the analyst is an optional layer
 * above security, and no outcome here is permitted to propagate into
 * scanning, quarantine, web protection or analytics.
 */
export const AnalystStatus = {
  OK: 'ok',
  UNAVAILABLE: 'unavailable',
  INVALID_INPUT: 'invalid-input',
  INVALID_RESPONSE: 'invalid-response',
  PROVIDER_ERROR: 'provider-error',
  NOT_FOUND: 'not-found',
} as const;
export type AnalystStatus = (typeof AnalystStatus)[keyof typeof AnalystStatus];

export type AnalystResponse =
  | { status: 'ok'; result: AnalystResult }
  | { status: Exclude<AnalystStatus, 'ok'>; message: string };

/**
 * What the renderer is told about the provider.
 *
 * There is deliberately no field describing network use. Phase 10's only
 * provider runs on this device, so "does this send my data somewhere" has a
 * single permanent answer and does not need to be reported per request.
 */
export interface AnalystStatusInfo {
  providerId: string;
  providerLabel: string;
  available: boolean;
  description: string;
}

/** A request, after validation. The renderer's raw input never reaches past this. */
export interface AnalystRequest {
  scope: AnalystScope;
  range: TimeRange;
  incidentId: string | null;
  question: string | null;
}

/**
 * Bounds on everything.
 *
 * The context is capped so one analysis can never become "dump the whole
 * database into a model": a bounded summary plus targeted evidence, nothing
 * more. The caps keep a single analysis predictable in cost no matter how
 * much history has accumulated.
 */
export const ANALYST_LIMITS = Object.freeze({
  /** Max characters in a user question. */
  question: 500,
  /** Max subjects included in a period context. */
  periodSubjects: 12,
  /** Max evidence items per subject. */
  evidencePerSubject: 12,
  /** Max timeline entries per subject. */
  timelinePerSubject: 12,
  /** Max characters for any single sanitized string. */
  text: 300,
  /** Max detections / hostnames / days carried into a period summary. */
  listItems: 8,
  /** Max statements of each kind in a result. */
  statements: 10,
  /** Max recommendations. */
  recommendations: 6,
  /** Hard ceiling on the serialized context, enforced before any provider call. */
  contextBytes: 24000,
});

export { TimeRange };
