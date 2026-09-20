// Core type vocabulary for the ATHOES Risk Engine.
//
// Everything here is a string-literal union built from a frozen const object:
// strongly typed at compile time, but still a plain string at runtime so it
// serializes cleanly into SQLite columns, the localhost API's JSON, and IPC
// payloads without a translation layer.

/** The five deterministic risk classifications a scan can produce. */
export const RiskLevel = {
  CLEAN: 'CLEAN',
  LOW_RISK: 'LOW_RISK',
  SUSPICIOUS: 'SUSPICIOUS',
  HIGH_RISK: 'HIGH_RISK',
  MALICIOUS: 'MALICIOUS',
} as const;
export type RiskLevel = (typeof RiskLevel)[keyof typeof RiskLevel];

/** How much the engine trusts its own classification. Never gates quarantine — see docs/RISK-ENGINE.md. */
export const Confidence = {
  LOW: 'LOW',
  MEDIUM: 'MEDIUM',
  HIGH: 'HIGH',
} as const;
export type Confidence = (typeof Confidence)[keyof typeof Confidence];

/** Which detection layer produced a piece of evidence. */
export const EvidenceSource = {
  HASH: 'hash',
  FILENAME: 'filename',
  HEURISTIC: 'heuristic',
  PE: 'pe',
  SCRIPT: 'script',
  ARCHIVE: 'archive',
  /** Phase 5: URL/domain analysis from the browser protection path. */
  WEB: 'web',
} as const;
export type EvidenceSource = (typeof EvidenceSource)[keyof typeof EvidenceSource];

/**
 * How strong a single indicator is on its own.
 *
 * `confirmed` is reserved for indicators that are sufficient by themselves —
 * they carry enough weight to reach MALICIOUS with no corroboration.
 */
export const EvidenceStrength = {
  INFORMATIONAL: 'informational',
  WEAK: 'weak',
  MEDIUM: 'medium',
  CONFIRMED: 'confirmed',
} as const;
export type EvidenceStrength = (typeof EvidenceStrength)[keyof typeof EvidenceStrength];

/**
 * Advisory only. The watcher's own settings gate
 * (protectionEnabled && downloadProtectionEnabled) remains the sole authority
 * on whether a file is actually quarantined — the engine never acts.
 */
export const RecommendedAction = {
  ALLOW: 'ALLOW',
  ALLOW_AND_RECORD: 'ALLOW_AND_RECORD',
  WARN: 'WARN',
  WARN_STRONGLY: 'WARN_STRONGLY',
  QUARANTINE: 'QUARANTINE',
} as const;
export type RecommendedAction = (typeof RecommendedAction)[keyof typeof RecommendedAction];

/**
 * A single normalized indicator.
 *
 * `id` is the stable rule identifier (the existing ScanReason.code), and
 * `subject` is what the rule fired against — the scanned file itself, or a
 * specific entry path inside an archive. Together they form the dedup key.
 */
export interface Evidence {
  id: string;
  source: EvidenceSource;
  subject: string;
  message: string;
  strength: EvidenceStrength;
  /** Catalogue weight for this rule before dedup/diminishing returns. */
  weight: number;
  /** Weight actually added to the score after dedup and diminishing returns. */
  effectiveWeight: number;
  /** False when this item was folded into an earlier identical indicator for scoring. */
  counted: boolean;
  metadata?: Record<string, unknown>;
}

/** The Risk Engine's complete, explainable output for one scanned file. */
export interface RiskAssessmentResult {
  riskLevel: RiskLevel;
  score: number;
  confidence: Confidence;
  evidence: Evidence[];
  recommendedAction: RecommendedAction;
  sources: EvidenceSource[];
}
