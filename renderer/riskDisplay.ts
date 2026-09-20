import type { RiskLevel } from '../desktop/risk/types';

/**
 * User-facing status word for a risk level, per the Phase 6 spec. MALICIOUS
 * only reads "Quarantined" when the file actually was — if quarantine was
 * off (or already failed) a malicious file can still sit un-quarantined, and
 * saying otherwise would be a false claim of safety action taken.
 */
export function describeStatus(riskLevel: RiskLevel | null, quarantined: boolean): string {
  if (!riskLevel) return 'Not assessed';
  switch (riskLevel) {
    case 'CLEAN':
      return 'Safe';
    case 'LOW_RISK':
      return 'Allowed';
    case 'SUSPICIOUS':
      return 'Warning';
    case 'HIGH_RISK':
      return 'High risk';
    case 'MALICIOUS':
      return quarantined ? 'Quarantined' : 'Malicious (not quarantined)';
  }
}

export function riskLevelLabel(riskLevel: RiskLevel | null): string {
  if (!riskLevel) return 'Not assessed';
  return riskLevel.replace('_', ' ');
}

export function riskLevelClass(riskLevel: RiskLevel | null): string {
  return riskLevel ? riskLevel.toLowerCase() : 'unknown';
}

export function formatHash(sha256: string): string {
  if (sha256.length <= 16) return sha256;
  return `${sha256.slice(0, 8)}…${sha256.slice(-8)}`;
}

export async function copyToClipboard(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}
