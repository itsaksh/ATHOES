import { stat } from 'fs/promises';
import * as path from 'path';
import { hashFile } from './hashScanner';
import { runHeuristics } from './heuristics';
import type { Blocklist } from './blocklist';
import type { ScanReason, Verdict } from './types';

export interface RiskAssessment {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  verdict: Verdict;
  reasons: ScanReason[];
}

function deriveVerdict(reasons: ScanReason[]): Verdict {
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

  return {
    fileName,
    sizeBytes: stats.size,
    sha256,
    verdict: deriveVerdict(reasons),
    reasons,
  };
}
