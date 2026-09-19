import type { Confidence, RiskLevel } from '../risk/types';

export type Verdict = 'clean' | 'suspicious' | 'malicious';

export interface ScanReason {
  code: string;
  message: string;
  severity: 'info' | 'warning' | 'critical';
}

export interface ScanResult {
  id: string;
  filePath: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  /**
   * The legacy three-value verdict, still the field that notifications, the
   * activity badge and the quarantine gate read. Derived from `riskLevel` and
   * exactly equivalent to the pre-Phase-3 severity rule.
   */
  verdict: Verdict;
  reasons: ScanReason[];
  scannedAt: string;
  quarantined: boolean;
  quarantinePath: string | null;
  /** Phase 3 Risk Engine output. Null on scan history recorded before Phase 3. */
  riskLevel: RiskLevel | null;
  riskScore: number | null;
  confidence: Confidence | null;
}

export interface QuarantineRecord {
  id: string;
  scanId: string;
  originalPath: string;
  quarantinePath: string;
  fileName: string;
  sha256: string;
  verdict: Verdict;
  reasons: ScanReason[];
  quarantinedAt: string;
  restored: boolean;
}
