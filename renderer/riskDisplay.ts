import type { RiskLevel } from '../desktop/risk/types';
import type { IncidentState } from '../desktop/incident/types';

/**
 * User-facing status word.
 *
 * Takes the DERIVED current quarantine state, not the historical
 * `scans.quarantined` flag. That flag is written once at scan time and never
 * cleared, so using it here previously made restored and deleted files read
 * "Quarantined" while the Quarantine tab correctly showed them as gone.
 *
 * When something actually happened to a file, that lifecycle fact describes
 * it better than its risk level does — a restored file is "Restored"
 * whatever it was scored. Only when no action was taken does the risk level
 * supply the word.
 */
export function describeStatus(riskLevel: RiskLevel | null, state: IncidentState): string {
  switch (state) {
    case 'quarantined':
      return 'Quarantined';
    case 'restored':
      return 'Restored';
    case 'deleted-from-quarantine':
      return 'Deleted from quarantine';
    case 'quarantine-record-missing':
      return 'No longer quarantined';
  }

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
      return 'Malicious (not quarantined)';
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
