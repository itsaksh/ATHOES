/**
 * Pure URL parsing and normalization for ATHOES web protection.
 *
 * Nothing here fetches, resolves, executes, or transmits anything. It takes a
 * string, hands it to the platform's URL parser, and reports what it found.
 * Malformed, hostile, or simply strange input yields a `null` analysis rather
 * than an exception — this runs on attacker-influenced strings.
 *
 * Deterministic by construction: no clock, no randomness, no I/O.
 */

/** Schemes ATHOES will analyze. Anything else is reported but never followed. */
export const WEB_SCHEMES = new Set(['http:', 'https:']);

const DEFAULT_PORTS: Record<string, string> = {
  'http:': '80',
  'https:': '443',
};

export interface UrlAnalysis {
  /** Canonical form used for display and as the evidence subject. */
  normalizedUrl: string;
  scheme: string;
  /** Lowercased, trailing dot removed. */
  hostname: string;
  /** Hostname labels, most specific first. */
  labels: string[];
  /** Explicit port, or null when the scheme's default is in use. */
  port: number | null;
  /** True when a port was given that is not the scheme's default. */
  hasNonDefaultPort: boolean;
  pathname: string;
  hasQuery: boolean;
  hasFragment: boolean;
  /** True when the URL carried a `user:pass@` section. */
  hasUserInfo: boolean;
  userInfo: string | null;
  isHttps: boolean;
  /** A recognized web scheme (http/https). */
  isWebScheme: boolean;
  hostIsIpv4: boolean;
  hostIsIpv6: boolean;
  /** Any hostname label using IDN punycode (`xn--`). */
  hasPunycode: boolean;
  /** Total length of the original URL string. */
  totalLength: number;
}

const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isIpv4(host: string): boolean {
  const match = IPV4_PATTERN.exec(host);
  if (!match) return false;
  return match.slice(1).every((octet) => {
    const n = Number(octet);
    return n >= 0 && n <= 255 && String(n) === String(Number(octet));
  });
}

/**
 * The WHATWG parser normalizes an IPv6 host to bracketed form, which is the
 * only shape we need to recognize.
 */
function isIpv6(host: string): boolean {
  return host.startsWith('[') && host.endsWith(']');
}

/**
 * Strips a single trailing dot from a hostname.
 *
 * `example.com.` and `example.com` are the same DNS name, and letting both
 * exist would mean a threat indicator matched one but not the other. Kept
 * consistent with the Phase 4 domain normalizer for exactly that reason.
 */
function normalizeHostname(host: string): string {
  const lowered = host.toLowerCase();
  return lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
}

/**
 * Parses and normalizes a URL.
 *
 * Returns null when the input is not a parseable URL at all. A parseable URL
 * with a non-web scheme (`file:`, `javascript:`, `data:`) IS analyzed and
 * reported, with `isWebScheme` false, so a caller can decline to act on it —
 * ATHOES never follows or evaluates such a URL.
 */
export function analyzeUrl(rawUrl: unknown): UrlAnalysis | null {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) return null;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }

  const hostname = normalizeHostname(parsed.hostname);
  const scheme = parsed.protocol.toLowerCase();

  // `parsed.port` is empty when the URL used the scheme's default port; the
  // WHATWG parser also drops an explicitly-written default (`:443` on https).
  const explicitPort = parsed.port === '' ? null : Number(parsed.port);
  const defaultPort = DEFAULT_PORTS[scheme];
  const hasNonDefaultPort =
    explicitPort !== null && (defaultPort === undefined || String(explicitPort) !== defaultPort);

  const userInfo = parsed.username || parsed.password ? `${parsed.username}${parsed.password ? ':***' : ''}` : null;

  const hostIsIpv6 = isIpv6(hostname);
  const hostIsIpv4 = !hostIsIpv6 && isIpv4(hostname);
  // An IP literal has no meaningful DNS labels.
  const labels = hostIsIpv4 || hostIsIpv6 || hostname === '' ? [] : hostname.split('.');

  return {
    normalizedUrl: parsed.toString(),
    scheme,
    hostname,
    labels,
    port: explicitPort,
    hasNonDefaultPort,
    pathname: parsed.pathname,
    hasQuery: parsed.search.length > 0,
    hasFragment: parsed.hash.length > 0,
    hasUserInfo: userInfo !== null,
    userInfo,
    isHttps: scheme === 'https:',
    isWebScheme: WEB_SCHEMES.has(scheme),
    hostIsIpv4,
    hostIsIpv6,
    hasPunycode: labels.some((label) => label.startsWith('xn--')),
    totalLength: rawUrl.length,
  };
}
