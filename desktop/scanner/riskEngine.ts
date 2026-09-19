import { stat } from 'fs/promises';
import * as path from 'path';
import { hashFile } from './hashScanner';
import { runHeuristics } from './heuristics';
import { assessRisk, verdictFromRiskLevel } from '../risk/engine';
import type { RiskAssessmentResult } from '../risk/types';
import { IndicatorClassification, type ThreatIntelSource } from '../intel/types';
import type { ScanReason, Verdict } from './types';

export interface RiskAssessment {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  verdict: Verdict;
  reasons: ScanReason[];
  /** Full Phase 3 Risk Engine output — score, level, confidence, normalized evidence. */
  risk: RiskAssessmentResult;
}

/**
 * The pre-Phase-3 verdict rule, kept as the reference implementation that the
 * Risk Engine's level-to-verdict mapping is asserted equivalent to. It is no
 * longer on the scanning path — see tests/riskEngine.test.ts.
 */
export function legacyVerdictFromReasons(reasons: readonly ScanReason[]): Verdict {
  if (reasons.some((r) => r.severity === 'critical')) return 'malicious';
  if (reasons.some((r) => r.severity === 'warning')) return 'suspicious';
  return 'clean';
}

/**
 * Turns a local threat-intelligence hash lookup into scanner evidence.
 *
 * An unknown hash produces NOTHING — no evidence, no score, no note. Absence
 * from a small local database says nothing about a file, and treating
 * "unknown" as "suspicious" would flag almost every legitimate download.
 *
 * Exactly one reason is emitted per matched hash, reusing the existing
 * `known-malicious-hash` rule id rather than inventing a parallel one, so the
 * Risk Engine's dedup and weighting apply unchanged and a match cannot be
 * counted twice.
 */
function hashIntelReasons(sha256: string, intel: ThreatIntelSource): ScanReason[] {
  // Prefer the richer lookup when the source supports classification; fall
  // back to the label-only form, which implies `malicious` as it always has.
  const match = intel.lookupHash?.(sha256) ?? null;
  const label = match ? match.indicator.reason : intel.hashLabel(sha256);
  if (!label) return [];

  const classification = match?.indicator.classification ?? IndicatorClassification.MALICIOUS;

  if (classification === IndicatorClassification.SUSPICIOUS) {
    return [
      {
        code: 'threat-intel-suspicious-hash',
        message: `File hash matches a local suspicious-file indicator: ${label}.`,
        severity: 'warning',
      },
    ];
  }

  return [
    {
      code: 'known-malicious-hash',
      message: `File hash matches a known threat: ${label}.`,
      severity: 'critical',
    },
  ];
}

export async function assessFile(filePath: string, intel: ThreatIntelSource): Promise<RiskAssessment> {
  const fileName = path.basename(filePath);
  const [stats, sha256] = await Promise.all([stat(filePath), hashFile(filePath)]);

  const reasons: ScanReason[] = [];

  reasons.push(...hashIntelReasons(sha256, intel));

  reasons.push(...(await runHeuristics(filePath, fileName)));

  const risk = assessRisk(reasons, fileName);

  return {
    fileName,
    sizeBytes: stats.size,
    sha256,
    verdict: verdictFromRiskLevel(risk.riskLevel),
    reasons,
    risk,
  };
}
