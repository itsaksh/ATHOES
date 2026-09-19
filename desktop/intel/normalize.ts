/**
 * Deterministic normalization for threat-intelligence indicator values.
 *
 * Every write and every lookup passes through these functions, so a hash or
 * domain has exactly one canonical stored form. That is what makes lookups
 * reproducible: the same input always normalizes to the same value, and
 * therefore always produces the same verdict against the same database.
 *
 * Both functions return null rather than throwing on malformed input. A
 * malformed indicator is rejected at write time and treated as "no match" at
 * lookup time — never as a reason to raise risk.
 */

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Canonical SHA-256: trimmed and lowercased, and exactly 64 hex characters.
 *
 * Anything else — a SHA-1, a truncated digest, a hash with `0x`, stray
 * punctuation, internal whitespace — is rejected rather than silently
 * coerced, because a half-matched hash is worse than no match at all.
 */
export function normalizeSha256(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  const candidate = input.trim().toLowerCase();
  return SHA256_PATTERN.test(candidate) ? candidate : null;
}

// A DNS label: 1-63 chars, alphanumeric, hyphens allowed but not at either end.
const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DOMAIN_LENGTH = 253;

/**
 * Canonical domain: trimmed, lowercased, with a single trailing dot removed
 * (`evil.example.` and `evil.example` are the same name in DNS and must not
 * become two separate indicators).
 *
 * Deliberately strict about what counts as a domain. A full URL, a path, a
 * port, an embedded credential, an IP address or a bare single label is
 * rejected — accepting those would let arbitrary text become a blocking rule,
 * which is exactly the failure mode that turns a blocklist into an outage.
 * Callers that hold a URL should parse it and pass `new URL(u).hostname`.
 */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== 'string') return null;

  let candidate = input.trim().toLowerCase();
  if (candidate.length === 0) return null;

  // Reject anything carrying URL structure rather than trying to salvage it.
  if (/[\s/\\@:?#]/.test(candidate)) return null;

  // A single trailing dot is the DNS root and is not significant here; more
  // than one, or a leading dot, is malformed.
  if (candidate.endsWith('.')) candidate = candidate.slice(0, -1);
  if (candidate.length === 0 || candidate.startsWith('.') || candidate.endsWith('.')) return null;

  if (candidate.length > MAX_DOMAIN_LENGTH) return null;

  const labels = candidate.split('.');
  // Require at least two labels: a bare `localhost` or `com` is not a useful
  // indicator and risks matching far more than intended.
  if (labels.length < 2) return null;
  if (!labels.every((label) => LABEL_PATTERN.test(label))) return null;

  // A dotted-quad is an IP, not a domain; domain rules must not capture them.
  if (/^\d+(\.\d+)*$/.test(candidate)) return null;

  return candidate;
}

/**
 * The hostname plus each of its parent domains, most specific first.
 *
 * Used to turn subdomain matching into a handful of indexed point lookups
 * instead of a scan of every stored domain: `a.b.evil.example` yields
 * `a.b.evil.example`, `b.evil.example`, `evil.example`, so a stored indicator
 * for `evil.example` is found in at most a few queries regardless of how
 * large the indicator set grows.
 *
 * The final single label (`example`) is excluded — matching a bare TLD is
 * never the intent, and normalizeDomain would have rejected it as an
 * indicator anyway.
 */
export function domainLookupCandidates(hostname: string): string[] {
  const normalized = normalizeDomain(hostname);
  if (!normalized) return [];

  const labels = normalized.split('.');
  const candidates: string[] = [];
  for (let i = 0; i <= labels.length - 2; i++) {
    candidates.push(labels.slice(i).join('.'));
  }
  return candidates;
}

/** Stable, deterministic identifier for an indicator. */
export function indicatorId(type: string, normalizedValue: string): string {
  return `${type}:${normalizedValue}`;
}
