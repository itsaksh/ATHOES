import type { Confidence, RiskLevel, RecommendedAction, Evidence } from '../risk/types';
import type { ScanReason } from '../scanner/types';

/**
 * Type vocabulary for incident investigation.
 *
 * An incident is NOT a database row. It is a read-time projection over
 * records ATHOES already persisted — scans, quarantine, web events and the
 * action log. Nothing here is ever written back, and nothing here computes
 * risk: every risk value on an incident comes from the existing Risk Engine
 * replayed over evidence that was persisted at scan time.
 */

/** What an incident is primarily about. */
export const IncidentObjectType = {
  FILE: 'file',
  WEB: 'web',
} as const;
export type IncidentObjectType = (typeof IncidentObjectType)[keyof typeof IncidentObjectType];

/**
 * Actions ATHOES records in the append-only log.
 *
 * Deliberately short. These are things the application DID, at the moment it
 * did them — not inferences, not lifecycle stages reconstructed after the
 * fact.
 */
export const ActionEventType = {
  QUARANTINE_RESTORED: 'quarantine-restored',
  QUARANTINE_DELETED: 'quarantine-deleted',
  MANUAL_SCAN_REQUESTED: 'manual-scan-requested',
} as const;
export type ActionEventType = (typeof ActionEventType)[keyof typeof ActionEventType];

export const ActionSubjectType = {
  SCAN: 'scan',
  QUARANTINE: 'quarantine',
} as const;
export type ActionSubjectType = (typeof ActionSubjectType)[keyof typeof ActionSubjectType];

/** One row of the append-only action log. */
export interface ActionEvent {
  id: string;
  occurredAt: string;
  action: ActionEventType;
  subjectType: ActionSubjectType;
  subjectId: string;
  /** Denormalised so the event survives its subject being pruned. */
  sha256: string | null;
  fileName: string | null;
  detail: Record<string, unknown> | null;
}

/** Fields a caller supplies; `id` and `occurredAt` are generated. */
export interface ActionEventInput {
  action: ActionEventType;
  subjectType: ActionSubjectType;
  subjectId: string;
  sha256?: string | null;
  fileName?: string | null;
  detail?: Record<string, unknown> | null;
  /** Injectable for deterministic tests. Defaults to now. */
  occurredAt?: string;
}

/**
 * The CURRENT state of an incident's primary object.
 *
 * `quarantine-record-missing` is the honest answer for a file quarantined
 * before the action log existed and later deleted: the quarantine row is
 * gone, no deletion was recorded, and guessing either way would be a lie.
 */
export const IncidentState = {
  /** Scanned, nothing was done to it. */
  NO_ACTION_TAKEN: 'no-action-taken',
  QUARANTINED: 'quarantined',
  RESTORED: 'restored',
  DELETED_FROM_QUARANTINE: 'deleted-from-quarantine',
  QUARANTINE_RECORD_MISSING: 'quarantine-record-missing',
} as const;
export type IncidentState = (typeof IncidentState)[keyof typeof IncidentState];

/** Ordered kinds, used as the deterministic tie-breaker after occurredAt. */
export const TimelineEventKind = {
  SCAN_COMPLETED: 'scan-completed',
  MANUAL_SCAN_REQUESTED: 'manual-scan-requested',
  QUARANTINED: 'quarantined',
  RESTORED: 'restored',
  DELETED: 'deleted',
  WEB_ASSESSED: 'web-assessed',
} as const;
export type TimelineEventKind = (typeof TimelineEventKind)[keyof typeof TimelineEventKind];

export interface IncidentTimelineEvent {
  /** Stable id of the underlying record, so the timeline can be deduped. */
  id: string;
  kind: TimelineEventKind;
  occurredAt: string;
  /** Plain factual description. Never implies causation. */
  description: string;
  /** True when this came from the action log rather than being inferred from a row. */
  recorded: boolean;
}

/**
 * Why two records are related.
 *
 * Every member here is an EXPLICIT, exact match on persisted data. There is
 * deliberately no member for temporal proximity, filename similarity, shared
 * risk level, or shared evidence rule — those are properties two unrelated
 * things can both happen to have, not connections between them.
 */
export const RelationshipType = {
  /** scan.id === quarantine.scanId */
  QUARANTINE_RECORD: 'quarantine-record',
  /** Byte-identical content. */
  SAME_SHA256: 'same-sha256',
  /** Same location on disk — says nothing about content. */
  SAME_FILE_PATH: 'same-file-path',
  /** action_events pointing at this subject. */
  RECORDED_ACTION: 'recorded-action',
  /** Exactly equal normalized hostname. */
  SAME_HOSTNAME: 'same-hostname',
  /** A parent domain of the hostname, via the Phase 4 candidate walk. */
  RELATED_DOMAIN: 'related-domain',
} as const;
export type RelationshipType = (typeof RelationshipType)[keyof typeof RelationshipType];

export const RelationshipStrength = {
  DIRECT: 'DIRECT',
  STRONG: 'STRONG',
  MODERATE: 'MODERATE',
  WEAK: 'WEAK',
} as const;
export type RelationshipStrength = (typeof RelationshipStrength)[keyof typeof RelationshipStrength];

export interface IncidentRelationship {
  /** Id of the related record (scan id, quarantine id, web event id, action id). */
  relatedId: string;
  relatedType: 'scan' | 'quarantine' | 'web-event' | 'action';
  relationship: RelationshipType;
  strength: RelationshipStrength;
  /** Factual, user-facing reason. Never "caused by" / "downloaded from". */
  reason: string;
  /** Short label for the related item, e.g. a file name or hostname. */
  label: string;
  occurredAt: string;
}

/**
 * An event that merely happened nearby in time.
 *
 * Structurally distinct from IncidentRelationship, and deliberately has NO
 * `relationship` or `strength` field, so no amount of UI carelessness can
 * present it as a connection.
 */
export interface TemporalContextEvent {
  relatedId: string;
  relatedType: 'scan' | 'web-event';
  label: string;
  occurredAt: string;
  /** Signed milliseconds from the incident's own timestamp. */
  offsetMs: number;
}

/** Evidence shown on an incident. Reuses the Risk Engine's own model. */
export type IncidentEvidence = Evidence;

export interface IncidentSummary {
  /** The underlying record's id — scan id for file incidents, web event id for web. */
  id: string;
  objectType: IncidentObjectType;
  /** File name, or hostname for a web incident. */
  title: string;
  occurredAt: string;
  riskLevel: RiskLevel | null;
  riskScore: number | null;
  confidence: Confidence | null;
  state: IncidentState | null;
  /** Present only for file incidents. */
  sha256?: string;
}

export interface IncidentDetail {
  id: string;
  objectType: IncidentObjectType;
  occurredAt: string;

  /**
   * The object under investigation.
   *
   * `filePath` is display-only. Nothing in the investigation path opens,
   * stats, resolves or reads it. `quarantinePath` is deliberately absent —
   * the renderer has no use for an internal quarantine location.
   */
  primary: {
    title: string;
    filePath?: string;
    sha256?: string;
    sizeBytes?: number;
    hostname?: string;
    scheme?: string;
  };

  riskLevel: RiskLevel | null;
  riskScore: number | null;
  confidence: Confidence | null;
  recommendedAction: RecommendedAction | null;
  state: IncidentState;
  /** Human-readable statement of the current state. */
  stateDescription: string;

  evidence: IncidentEvidence[];
  /** Original scanner reasons, preserved verbatim. */
  reasons: ScanReason[];
  sources: string[];

  timeline: IncidentTimelineEvent[];
  related: IncidentRelationship[];
  temporalContext: TemporalContextEvent[];

  /** True when some referenced record has been pruned or deleted. */
  hasMissingRecords: boolean;
}

/** Server-side caps, so one incident can never return an unbounded payload. */
export const INCIDENT_LIMITS = Object.freeze({
  timeline: 200,
  evidence: 100,
  related: 50,
  temporalContext: 25,
  listDefault: 50,
  listMax: 500,
});

/** Window either side of an incident that counts as "around the same time". */
export const TEMPORAL_CONTEXT_WINDOW_MS = 5 * 60 * 1000;

export interface IncidentListOptions {
  limit?: number;
  riskLevel?: RiskLevel;
  type?: IncidentObjectType;
  search?: string;
}
