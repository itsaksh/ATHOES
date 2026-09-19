/**
 * Local threat-intelligence type vocabulary.
 *
 * "Local" is the whole point: every indicator lives in the user's own SQLite
 * database. ATHOES never uploads a file, a hash, or a URL anywhere to answer a
 * lookup, and there is no remote feed in this phase.
 */

/** Indicator kinds supported in Phase 4. Deliberately just two. */
export const IndicatorType = {
  SHA256: 'sha256',
  DOMAIN: 'domain',
} as const;
export type IndicatorType = (typeof IndicatorType)[keyof typeof IndicatorType];

/**
 * What the indicator asserts about its value.
 *
 * There is no `clean` classification: an indicator's absence means "not known
 * to this database", which is not the same as "safe" and must never raise risk
 * on its own.
 */
export const IndicatorClassification = {
  MALICIOUS: 'malicious',
  SUSPICIOUS: 'suspicious',
} as const;
export type IndicatorClassification =
  (typeof IndicatorClassification)[keyof typeof IndicatorClassification];

/** Where an indicator came from. */
export const IndicatorSource = {
  /** Shipped with ATHOES — currently the EICAR and test-domain entries only. */
  SEED: 'seed',
  /** Added by the user through ATHOES itself. */
  USER: 'user',
  /** Imported from a local blocklist file. */
  IMPORT: 'import',
} as const;
export type IndicatorSource = (typeof IndicatorSource)[keyof typeof IndicatorSource];

/** A stored indicator, exactly as persisted. */
export interface ThreatIndicator {
  /** Stable and deterministic: `${type}:${normalizedValue}`. */
  id: string;
  type: IndicatorType;
  /** Always the normalized form — see normalize.ts. */
  value: string;
  classification: IndicatorClassification;
  source: IndicatorSource;
  /** Human-readable explanation, surfaced verbatim in the evidence trail. */
  reason: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Fields accepted when writing an indicator; the rest are derived. */
export interface ThreatIndicatorInput {
  type: IndicatorType;
  value: string;
  classification: IndicatorClassification;
  source: IndicatorSource;
  reason: string;
  enabled?: boolean;
}

/**
 * A successful lookup. `matchedValue` is what actually matched, which for a
 * domain may be a parent of the hostname queried (a hit on `evil.example` for
 * `login.evil.example`).
 */
export interface IndicatorMatch {
  indicator: ThreatIndicator;
  matchedValue: string;
}

/**
 * The narrow lookup surface the scanners depend on.
 *
 * Both the SQLite-backed ThreatIntel and the legacy JSON Blocklist satisfy
 * this structurally, so production can move to the database without the
 * scanners, the API, or any existing test needing to know which one they hold.
 */
export interface ThreatIntelSource {
  /** Reason text for a known-bad hash, or null when the hash is unknown. */
  hashLabel(sha256: string): string | null;
  /** Matching domain entry, or null when the hostname is unknown. */
  matchDomain(hostname: string): { domain: string; label: string } | null;
  /** Every known domain indicator, for the Chrome extension's cached list. */
  listDomains(): { domain: string; label: string; addedAt: string }[];
  /**
   * Full match including classification, when the source can provide one.
   *
   * Optional so the legacy JSON Blocklist still satisfies this interface. A
   * source without it is treated as asserting `malicious` for anything
   * hashLabel returns, which is exactly the pre-Phase-4 behavior.
   */
  lookupHash?(sha256: string): IndicatorMatch | null;
  /** Full domain match including classification, when available. */
  lookupDomain?(hostname: string): IndicatorMatch | null;
}
