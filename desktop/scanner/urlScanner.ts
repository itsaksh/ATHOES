import { IndicatorClassification, type ThreatIntelSource } from '../intel/types';

export interface UrlCheckResult {
  blocked: boolean;
  hostname: string | null;
  label: string | null;
  /**
   * Phase 4 additions. `matchedIndicator` is the domain that actually matched,
   * which may be a parent of `hostname` — so a block on `login.evil.example`
   * can say plainly that the indicator was for `evil.example`.
   */
  matchedIndicator?: string | null;
  classification?: IndicatorClassification | null;
  reason?: string | null;
}

/**
 * Checks a URL's hostname against local domain intelligence.
 *
 * An unparseable URL, or a hostname with no matching indicator, is not
 * blocked. Unknown is not malicious — the local indicator set is tiny, and
 * blocking on absence of knowledge would break normal browsing.
 */
export function checkUrl(rawUrl: string, intel: ThreatIntelSource): UrlCheckResult {
  let hostname: string;
  try {
    hostname = new URL(rawUrl).hostname;
  } catch {
    return { blocked: false, hostname: null, label: null, matchedIndicator: null, classification: null, reason: null };
  }

  const detailed = intel.lookupDomain?.(hostname) ?? null;
  if (detailed) {
    return {
      blocked: true,
      hostname,
      label: detailed.indicator.reason,
      matchedIndicator: detailed.matchedValue,
      classification: detailed.indicator.classification,
      reason: `Domain matched a local ${detailed.indicator.classification}-domain indicator: ${detailed.indicator.reason}.`,
    };
  }

  // Sources without classification support (the legacy JSON blocklist) still
  // work through the original label-only path.
  const match = intel.matchDomain(hostname);
  return {
    blocked: match !== null,
    hostname,
    label: match?.label ?? null,
    matchedIndicator: match?.domain ?? null,
    classification: match ? IndicatorClassification.MALICIOUS : null,
    reason: match ? `Domain matched a local malicious-domain indicator: ${match.label}.` : null,
  };
}
