import type { ScanReason, Verdict } from '../scanner/types';
import {
  Confidence,
  EvidenceSource,
  EvidenceStrength,
  RecommendedAction,
  RiskLevel,
  type Evidence,
  type RiskAssessmentResult,
} from './types';
import {
  CONFIRMED_WEIGHT,
  INFORMATIONAL_WEIGHT,
  MAX_RULE_WEIGHT_MULTIPLIER,
  MEDIUM_WEIGHT,
  REPEAT_WEIGHT_FACTOR,
  RULE_CATALOGUE,
  WEAK_WEIGHT,
  levelForScore,
  type RuleDefinition,
} from './weights';

/**
 * The ATHOES Risk Engine.
 *
 * Pure and deterministic: the same evidence always produces the same score,
 * the same level, and the same confidence. No clock, no randomness, no
 * network, no model. It classifies only — acting on the classification stays
 * with the existing response pipeline.
 */

/**
 * Archive and nested-entry findings prefix their message with the entry path,
 * e.g. `"docs/invoice.pdf.exe": File name disguises ...`. Recovering that
 * prefix gives each finding a distinct subject, so ten masquerading entries
 * stay ten separate pieces of evidence instead of collapsing into one.
 */
function subjectFromMessage(message: string, fallback: string): string {
  const match = /^"([^"]+)"/.exec(message);
  return match ? match[1] : fallback;
}

/**
 * Weight for a rule id the catalogue does not know about — a rule added by a
 * later phase that nobody remembered to register here. Falling back to the
 * emitting scanner's own severity keeps an unregistered rule scoring sanely
 * (and keeps legacy-verdict equivalence intact) instead of silently counting
 * for zero.
 */
function fallbackDefinition(severity: ScanReason['severity']): RuleDefinition {
  if (severity === 'critical') {
    return { source: EvidenceSource.HEURISTIC, strength: EvidenceStrength.CONFIRMED, weight: CONFIRMED_WEIGHT };
  }
  if (severity === 'warning') {
    return { source: EvidenceSource.HEURISTIC, strength: EvidenceStrength.WEAK, weight: WEAK_WEIGHT };
  }
  return { source: EvidenceSource.HEURISTIC, strength: EvidenceStrength.INFORMATIONAL, weight: INFORMATIONAL_WEIGHT };
}

/**
 * Turns raw ScanReasons into the normalized evidence model, applying dedup
 * and diminishing returns.
 *
 * Nothing is discarded: every original reason survives as an Evidence item
 * with its human-readable message intact, so the dashboard and notifications
 * keep the full Phase 2 detail. What dedup changes is only whether an item
 * contributes to the score.
 *
 *  - An exact repeat of the same (rule id, subject) contributes nothing. This
 *    is what stops one script matching four downloader patterns from scoring
 *    four times for a single underlying characteristic.
 *  - The same rule firing against different subjects contributes at a halved
 *    rate, capped at twice the rule's base weight.
 */
export function normalizeEvidence(reasons: readonly ScanReason[], defaultSubject: string): Evidence[] {
  const seenSubjectsByRule = new Map<string, Set<string>>();
  const accruedByRule = new Map<string, number>();

  return reasons.map((reason) => {
    const definition = RULE_CATALOGUE[reason.code] ?? fallbackDefinition(reason.severity);
    const subject = subjectFromMessage(reason.message, defaultSubject);

    let seenSubjects = seenSubjectsByRule.get(reason.code);
    if (!seenSubjects) {
      seenSubjects = new Set<string>();
      seenSubjectsByRule.set(reason.code, seenSubjects);
    }

    let effectiveWeight = 0;
    let counted = false;

    if (!seenSubjects.has(subject)) {
      seenSubjects.add(subject);
      counted = true;

      const alreadyAccrued = accruedByRule.get(reason.code) ?? 0;
      const isRepeat = alreadyAccrued > 0;
      const rawWeight = isRepeat ? definition.weight * REPEAT_WEIGHT_FACTOR : definition.weight;
      const ceiling = definition.weight * MAX_RULE_WEIGHT_MULTIPLIER;

      effectiveWeight = Math.max(0, Math.min(rawWeight, ceiling - alreadyAccrued));
      accruedByRule.set(reason.code, alreadyAccrued + effectiveWeight);
    }

    return {
      id: reason.code,
      source: definition.source,
      subject,
      message: reason.message,
      strength: definition.strength,
      weight: definition.weight,
      effectiveWeight,
      counted,
      metadata: { severity: reason.severity },
    };
  });
}

/**
 * Deterministic confidence in the classification.
 *
 * Confidence is about corroboration, not probability — it deliberately makes
 * no statistical claim. It is recorded and displayed; it never gates
 * quarantine.
 *
 *   HIGH    a confirmed indicator fired, or three or more independent
 *           detection sources agree
 *   MEDIUM  two independent sources agree, or a single source produced a
 *           medium-strength indicator, or nothing was found at all
 *   LOW     a lone weak indicator, or informational findings only
 *
 * "Nothing found" is MEDIUM rather than HIGH on purpose: the engine's
 * coverage is limited (no 7z/RAR, no certificate-chain validation, no cloud
 * intelligence, no behavioral analysis), so a clean result is a statement
 * about what ATHOES checked, not a guarantee.
 */
export function deriveConfidence(evidence: readonly Evidence[]): Confidence {
  if (evidence.length === 0) return Confidence.MEDIUM;

  const substantive = evidence.filter((e) => e.counted && e.strength !== EvidenceStrength.INFORMATIONAL);
  if (substantive.some((e) => e.strength === EvidenceStrength.CONFIRMED)) return Confidence.HIGH;

  const distinctSources = new Set(substantive.map((e) => e.source)).size;
  if (distinctSources >= 3) return Confidence.HIGH;
  if (distinctSources === 2) return Confidence.MEDIUM;
  if (distinctSources === 1 && substantive.some((e) => e.strength === EvidenceStrength.MEDIUM)) {
    return Confidence.MEDIUM;
  }
  return Confidence.LOW;
}

/**
 * Advisory response for a risk level. The engine never acts on this — the
 * watcher's settings gate decides what actually happens to the file.
 */
export function recommendedActionFor(level: RiskLevel): RecommendedAction {
  switch (level) {
    case RiskLevel.CLEAN:
      return RecommendedAction.ALLOW;
    case RiskLevel.LOW_RISK:
      return RecommendedAction.ALLOW_AND_RECORD;
    case RiskLevel.SUSPICIOUS:
      return RecommendedAction.WARN;
    case RiskLevel.HIGH_RISK:
      return RecommendedAction.WARN_STRONGLY;
    case RiskLevel.MALICIOUS:
      return RecommendedAction.QUARANTINE;
  }
}

/**
 * Collapses the five-level classification back onto the pre-Phase-3
 * three-value verdict that the database, notifications, activity badges and
 * quarantine gate all still speak.
 *
 * Because the weight bands were chosen to line up with the old severity
 * bands, this is exactly equivalent to the original
 * "any critical => malicious, any warning => suspicious, else clean" rule.
 * tests/riskEngine.test.ts asserts that equivalence directly.
 */
export function verdictFromRiskLevel(level: RiskLevel): Verdict {
  switch (level) {
    case RiskLevel.MALICIOUS:
      return 'malicious';
    case RiskLevel.HIGH_RISK:
    case RiskLevel.SUSPICIOUS:
      return 'suspicious';
    case RiskLevel.LOW_RISK:
    case RiskLevel.CLEAN:
      return 'clean';
  }
}

/**
 * Classifies a set of scanner findings. `subject` is the scanned file's name,
 * used as the default attribution for findings that do not name an archive
 * entry of their own.
 */
export function assessRisk(reasons: readonly ScanReason[], subject: string): RiskAssessmentResult {
  const evidence = normalizeEvidence(reasons, subject);

  const score = Math.round(evidence.reduce((total, item) => total + item.effectiveWeight, 0));
  const riskLevel = levelForScore(score);

  // Sorted so the same evidence always yields an identically-ordered list.
  const sources = [...new Set(evidence.filter((e) => e.counted).map((e) => e.source))].sort();

  return {
    riskLevel,
    score,
    confidence: deriveConfidence(evidence),
    evidence,
    recommendedAction: recommendedActionFor(riskLevel),
    sources,
  };
}

export { MEDIUM_WEIGHT, WEAK_WEIGHT, CONFIRMED_WEIGHT, INFORMATIONAL_WEIGHT };
