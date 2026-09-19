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
  verdict: Verdict;
  reasons: ScanReason[];
  scannedAt: string;
  quarantined: boolean;
  quarantinePath: string | null;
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
