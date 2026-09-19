import { EvidenceSource, EvidenceStrength, RiskLevel } from './types';

/**
 * The rule catalogue: every ScanReason.code the Phase 2 scanners can emit,
 * mapped to its detection source, strength, and score weight.
 *
 * WEIGHT BANDS ARE ALIGNED WITH THE LEGACY SEVERITY BANDS ON PURPOSE.
 *
 * Before Phase 3, a verdict was derived as: any `critical` reason => malicious,
 * else any `warning` => suspicious, else clean. The weights below are chosen so
 * that the new five-level classification collapses back onto exactly that
 * three-level verdict (see verdictFromRiskLevel + the equivalence test in
 * tests/riskEngine.test.ts). That is what makes Phase 3 a pure addition: no
 * file that is quarantined today stops being quarantined.
 *
 *   confirmed (100) <- was `critical` : sufficient alone, reaches MALICIOUS
 *   medium    (30)  <- was `warning`
 *   weak      (20)  <- was `warning`  : still lands at/above the SUSPICIOUS floor
 *   info      (5)   <- was `info`     : several together stay inside LOW_RISK
 */
export const INFORMATIONAL_WEIGHT = 5;
export const WEAK_WEIGHT = 20;
export const MEDIUM_WEIGHT = 30;
export const CONFIRMED_WEIGHT = 100;

export interface RuleDefinition {
  source: EvidenceSource;
  strength: EvidenceStrength;
  weight: number;
}

const confirmed = (source: EvidenceSource): RuleDefinition => ({
  source,
  strength: EvidenceStrength.CONFIRMED,
  weight: CONFIRMED_WEIGHT,
});
const medium = (source: EvidenceSource): RuleDefinition => ({
  source,
  strength: EvidenceStrength.MEDIUM,
  weight: MEDIUM_WEIGHT,
});
const weak = (source: EvidenceSource): RuleDefinition => ({
  source,
  strength: EvidenceStrength.WEAK,
  weight: WEAK_WEIGHT,
});
const informational = (source: EvidenceSource): RuleDefinition => ({
  source,
  strength: EvidenceStrength.INFORMATIONAL,
  weight: INFORMATIONAL_WEIGHT,
});

export const RULE_CATALOGUE: Readonly<Record<string, RuleDefinition>> = Object.freeze({
  // --- Confirmed: sufficient on their own (was severity 'critical') ---------
  'known-malicious-hash': confirmed(EvidenceSource.HASH),
  'double-extension-masquerade': confirmed(EvidenceSource.FILENAME),
  'content-type-mismatch': confirmed(EvidenceSource.FILENAME),
  'suspicious-script-pattern': confirmed(EvidenceSource.SCRIPT),
  'pe-injection-api-combo': confirmed(EvidenceSource.PE),
  'archive-too-many-entries': confirmed(EvidenceSource.ARCHIVE),
  'archive-too-large': confirmed(EvidenceSource.ARCHIVE),
  'archive-suspicious-compression-ratio': confirmed(EvidenceSource.ARCHIVE),

  // --- Medium (was severity 'warning') -------------------------------------
  'pe-suspicious-imports': medium(EvidenceSource.PE),
  'macro-enabled-document': medium(EvidenceSource.HEURISTIC),
  // Phase 4: a hash an indicator classifies as suspicious rather than
  // malicious. Deliberately NOT confirmed - it should need corroboration.
  'threat-intel-suspicious-hash': medium(EvidenceSource.HASH),

  // --- Weak (was severity 'warning') ---------------------------------------
  'executable-extension': weak(EvidenceSource.FILENAME),
  'pe-high-entropy-section': weak(EvidenceSource.PE),
  'pe-possible-packing': weak(EvidenceSource.PE),

  // --- Informational (was severity 'info') ---------------------------------
  'pe-signed': informational(EvidenceSource.PE),
  'pe-unsigned': informational(EvidenceSource.PE),
  'pe-overlay-data': informational(EvidenceSource.PE),
  'pe-timestamp-anomaly': informational(EvidenceSource.PE),
  'pe-too-large-to-analyze': informational(EvidenceSource.PE),
  'archive-unreadable': informational(EvidenceSource.ARCHIVE),
  'archive-too-large-to-read': informational(EvidenceSource.ARCHIVE),
});

/**
 * Score boundaries. Inclusive lower bounds; a score always maps to exactly one
 * level, and the mapping is total (every non-negative integer has a level).
 *
 *     0        CLEAN        no evidence at all
 *     1 -  19  LOW_RISK     informational findings only
 *    20 -  69  SUSPICIOUS   one or two weak/medium indicators
 *    70 -  99  HIGH_RISK    three or more independent warnings accumulating
 *   100 +      MALICIOUS    at least one confirmed indicator
 *
 * The SUSPICIOUS floor is deliberately equal to WEAK_WEIGHT so that one weak
 * indicator (e.g. a bare `.exe`) classifies as SUSPICIOUS, preserving the
 * pre-Phase-3 behavior for that case.
 *
 * The HIGH_RISK floor of 70 sits just above two medium indicators (60), so
 * reaching it genuinely requires a third independent signal rather than any
 * two warnings.
 */
export const SCORE_BOUNDARIES = Object.freeze({
  LOW_RISK: 1,
  SUSPICIOUS: 20,
  HIGH_RISK: 70,
  MALICIOUS: 100,
});

export function levelForScore(score: number): RiskLevel {
  if (score >= SCORE_BOUNDARIES.MALICIOUS) return RiskLevel.MALICIOUS;
  if (score >= SCORE_BOUNDARIES.HIGH_RISK) return RiskLevel.HIGH_RISK;
  if (score >= SCORE_BOUNDARIES.SUSPICIOUS) return RiskLevel.SUSPICIOUS;
  if (score >= SCORE_BOUNDARIES.LOW_RISK) return RiskLevel.LOW_RISK;
  return RiskLevel.CLEAN;
}

/**
 * Diminishing returns for a rule that fires repeatedly against different
 * subjects (e.g. ten masquerading entries in one archive). The first hit
 * counts in full, each later hit at half weight, and the per-rule total is
 * capped at twice the base weight — so one archive cannot inflate a score
 * without bound, while the individual findings are all still preserved for
 * display.
 */
export const REPEAT_WEIGHT_FACTOR = 0.5;
export const MAX_RULE_WEIGHT_MULTIPLIER = 2;
