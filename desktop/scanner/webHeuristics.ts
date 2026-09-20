import * as path from 'path';
import type { ScanReason } from './types';
import type { UrlAnalysis } from './urlAnalysis';

/**
 * Structural URL heuristics.
 *
 * Every check here is deterministic and derived purely from the parsed URL —
 * no network, no page content, no browsing history.
 *
 * These signals are deliberately WEAK. Each one alone describes something
 * unusual, not something malicious: plenty of legitimate sites are served
 * over IP addresses, use non-standard ports, or have long hostnames. They are
 * weighted so a single structural signal lands at LOW_RISK (recorded, allowed)
 * and only an accumulation reaches SUSPICIOUS or HIGH_RISK. Reaching MALICIOUS
 * requires threat intelligence, never structure alone.
 */

// Thresholds. Named and exported so tests exercise the boundary rather than a
// magic number, and so tuning happens in one visible place.
export const WEB_THRESHOLDS = Object.freeze({
  /** Labels beyond the registrable domain before depth looks engineered. */
  maxSubdomainLabels: 4,
  maxHostnameLength: 60,
  maxUrlLength: 200,
  /** Hyphens across the whole hostname. */
  maxHostnameHyphens: 4,
  /** Percent-escapes in the path before encoding looks like obfuscation. */
  maxPercentEncodings: 4,
});

/**
 * Ports that are ordinary for web traffic. Anything else is noted — not
 * condemned; development and self-hosted services legitimately use odd ports.
 */
const COMMON_WEB_PORTS = new Set([80, 443, 8080, 8443, 3000, 5000, 8000]);

/** Extensions that, served directly from a path, mean "this is a download". */
const EXECUTABLE_PATH_EXTENSIONS = new Set([
  '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.js', '.jar',
  '.msi', '.hta', '.ps1', '.apk', '.dmg', '.lnk', '.cpl',
]);

/**
 * Tokens that look like a top-level domain. Used to spot a full domain name
 * hiding inside a subdomain — NOT to identify brands.
 */
const TLD_LIKE_TOKENS = new Set([
  'com', 'net', 'org', 'io', 'co', 'gov', 'edu', 'info', 'biz', 'app', 'dev',
]);

function checkSubdomainDepth(url: UrlAnalysis): ScanReason | null {
  if (url.labels.length <= WEB_THRESHOLDS.maxSubdomainLabels) return null;
  return {
    code: 'web-excessive-subdomains',
    message: `Hostname has ${url.labels.length} labels — unusually deep nesting, sometimes used to push the real domain out of view.`,
    severity: 'warning',
  };
}

function checkHostnameLength(url: UrlAnalysis): ScanReason | null {
  if (url.hostname.length <= WEB_THRESHOLDS.maxHostnameLength) return null;
  return {
    code: 'web-long-hostname',
    message: `Hostname is ${url.hostname.length} characters long, well beyond typical.`,
    severity: 'warning',
  };
}

function checkUrlLength(url: UrlAnalysis): ScanReason | null {
  if (url.totalLength <= WEB_THRESHOLDS.maxUrlLength) return null;
  return {
    code: 'web-excessive-url-length',
    message: `URL is ${url.totalLength} characters long.`,
    severity: 'warning',
  };
}

function checkHyphenation(url: UrlAnalysis): ScanReason | null {
  const hyphens = (url.hostname.match(/-/g) ?? []).length;
  if (hyphens <= WEB_THRESHOLDS.maxHostnameHyphens) return null;
  return {
    code: 'web-excessive-hyphens',
    message: `Hostname contains ${hyphens} hyphens, a pattern common in disposable lookalike domains.`,
    severity: 'warning',
  };
}

/**
 * Credentials embedded in a URL. `https://paypal.com@evil.example/` renders
 * the trustworthy-looking part before the `@` while actually visiting
 * `evil.example` — a long-standing phishing technique, and the strongest
 * purely structural signal here.
 */
function checkUserInfo(url: UrlAnalysis): ScanReason | null {
  if (!url.hasUserInfo) return null;
  return {
    code: 'web-userinfo-credentials',
    message: `URL embeds credentials before the hostname ("${url.userInfo}@…"), which can disguise the site actually being visited (${url.hostname}).`,
    severity: 'warning',
  };
}

function checkPort(url: UrlAnalysis): ScanReason | null {
  if (!url.hasNonDefaultPort || url.port === null) return null;
  if (COMMON_WEB_PORTS.has(url.port)) return null;
  return {
    code: 'web-unusual-port',
    message: `Connects on port ${url.port}, which is not a common web port.`,
    severity: 'warning',
  };
}

function checkExecutablePath(url: UrlAnalysis): ScanReason | null {
  const extension = path.extname(url.pathname).toLowerCase();
  if (!EXECUTABLE_PATH_EXTENSIONS.has(extension)) return null;
  return {
    code: 'web-suspicious-executable-path',
    message: `URL points directly at a "${extension}" file, which runs code when opened.`,
    severity: 'warning',
  };
}

function checkEncoding(url: UrlAnalysis): ScanReason | null {
  const escapes = (url.pathname.match(/%[0-9a-fA-F]{2}/g) ?? []).length;
  if (escapes <= WEB_THRESHOLDS.maxPercentEncodings) return null;
  return {
    code: 'web-excessive-encoding',
    message: `Path contains ${escapes} percent-escaped characters, which can hide its real content.`,
    severity: 'warning',
  };
}

function checkPunycode(url: UrlAnalysis): ScanReason | null {
  if (!url.hasPunycode) return null;
  return {
    code: 'web-punycode-hostname',
    message: `Hostname uses punycode (internationalized characters): ${url.hostname}. Legitimate for non-Latin domains, but also used to imitate familiar names.`,
    severity: 'info',
  };
}

function checkIpHost(url: UrlAnalysis): ScanReason | null {
  if (!url.hostIsIpv4 && !url.hostIsIpv6) return null;
  return {
    code: 'web-ip-host',
    message: `Site is reached by IP address (${url.hostname}) rather than a domain name. Common for local and self-hosted services, so on its own this means little.`,
    severity: 'info',
  };
}

function checkTransport(url: UrlAnalysis): ScanReason | null {
  if (url.isHttps || !url.isWebScheme) return null;
  return {
    code: 'web-insecure-transport',
    message: 'Connection uses plain HTTP, so traffic is not encrypted in transit.',
    severity: 'info',
  };
}

/**
 * A full domain name hiding inside a subdomain, e.g.
 * `www.paypal.com.evil.example` or `paypal-com.evil.example`.
 *
 * This is structural, NOT brand-based. It looks for a TLD-like token appearing
 * in the subdomain portion, which means the visible left-hand side of the
 * hostname reads like one site while the actual registrable domain is another.
 * There is no hardcoded brand list, and the finding is recorded as evidence
 * needing corroboration rather than a verdict — some legitimate hosts really
 * do have a label like `dev` or `app`.
 */
function checkEmbeddedDomain(url: UrlAnalysis): ScanReason | null {
  // Everything except the registrable domain's two final labels.
  if (url.labels.length < 3) return null;
  const subdomainLabels = url.labels.slice(0, -2);

  for (const label of subdomainLabels) {
    // `paypal.com.evil.example` -> a bare `com` label in the subdomain.
    if (TLD_LIKE_TOKENS.has(label)) {
      return {
        code: 'web-embedded-domain-in-subdomain',
        message: `Subdomain contains "${label}", making the start of the hostname read like a different site. The domain actually being visited is "${url.labels.slice(-2).join('.')}".`,
        severity: 'warning',
      };
    }
    // `paypal-com.evil.example` -> a TLD-like token glued on with a hyphen.
    const hyphenTail = label.split('-').pop();
    if (hyphenTail && TLD_LIKE_TOKENS.has(hyphenTail) && label.includes('-')) {
      return {
        code: 'web-embedded-domain-in-subdomain',
        message: `Subdomain "${label}" imitates a domain name, while the domain actually being visited is "${url.labels.slice(-2).join('.')}".`,
        severity: 'warning',
      };
    }
  }
  return null;
}

/**
 * Runs every structural check. Each rule fires at most once per URL, so a
 * single underlying characteristic can never be counted twice.
 */
export function runWebHeuristics(url: UrlAnalysis): ScanReason[] {
  const checks = [
    checkUserInfo,
    checkEmbeddedDomain,
    checkExecutablePath,
    checkSubdomainDepth,
    checkHostnameLength,
    checkUrlLength,
    checkHyphenation,
    checkEncoding,
    checkPort,
    checkPunycode,
    checkIpHost,
    checkTransport,
  ];

  const reasons: ScanReason[] = [];
  for (const check of checks) {
    const reason = check(url);
    if (reason) reasons.push(reason);
  }
  return reasons;
}
