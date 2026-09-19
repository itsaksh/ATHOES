import { stat } from 'fs/promises';
import * as path from 'path';
import { hashFile } from './hashScanner';
import { runHeuristics } from './heuristics';
import { assessRisk, verdictFromRiskLevel } from '../risk/engine';
import type { RiskAssessmentResult } from '../risk/types';
import type { Blocklist } from './blocklist';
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

export async function assessFile(filePath: string, blocklist: Blocklist): Promise<RiskAssessment> {
  const fileName = path.basename(filePath);
  const [stats, sha256] = await Promise.all([stat(filePath), hashFile(filePath)]);

  const reasons: ScanReason[] = [];

  const label = blocklist.hashLabel(sha256);
  if (label) {
    reasons.push({
      code: 'known-malicious-hash',
      message: `File hash matches a known threat: ${label}.`,
      severity: 'critical',
    });
  }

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
