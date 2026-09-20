# Safe Web Protection

## What this is, and what it is not

ATHOES compares a URL against a local indicator list and a set of structural
rules, then decides whether to warn you. That is the entire mechanism.

**It is not** a firewall, a proxy, or a network security product. There is no
HTTPS interception, no TLS termination, no packet inspection, no filtering
driver, no system proxy change, and no certificate installed. ATHOES never
fetches, resolves, or opens a URL it is asked to assess.

**It does not read your browsing.** The extension reports the URL of a
main-frame navigation so ATHOES can decide whether to warn you, and nothing
else. No cookies, no passwords, no form data, no page content, no history, no
telemetry, no analytics.

## Flow

```
Chrome: onBeforeNavigate (main frame, http/https only)
                  │
                  ▼  POST /api/web/assess   (127.0.0.1, token-authenticated)
        ┌─────────────────────────────────────────┐
        │  urlAnalysis.ts   parse + normalize     │
        │  threatIntel      local domain lookup   │  (Phase 4, reused)
        │  webHeuristics.ts structural signals    │
        └─────────────────────────────────────────┘
                  │  ScanReason[]
                  ▼
           Phase 3 Risk Engine (assessRisk)   ← unchanged
                  │
                  ▼
   CLEAN → allow │ LOW_RISK → record │ SUSPICIOUS/HIGH_RISK → warn │ MALICIOUS → block
```

All analysis is in the desktop app, so there is one Risk Engine and one set of
rules, unit-tested in one place. The extension stays thin.

**Offline fallback:** if the desktop app is not running, the extension falls
back to its cached known-malicious domain list and blocks on that alone.
Structural heuristics need the desktop analyzer and are simply skipped — you
lose the new signals, not the old protection.

## Action mapping

| Risk level | Action | What the user sees |
|---|---|---|
| `CLEAN` | allow | nothing |
| `LOW_RISK` | record | nothing; recorded in local web history |
| `SUSPICIOUS` | warn | interstitial, cautious wording |
| `HIGH_RISK` | warn strongly | interstitial, "recommends not continuing" |
| `MALICIOUS` | block | interstitial, page not loaded |

Only `MALICIOUS` blocks, and only threat intelligence reaches `MALICIOUS`
(see the invariant below). A structural heuristic being wrong must never cost
someone access to a legitimate site.

## Signals and weights

Rules register in the same `RULE_CATALOGUE` as file rules and score through the
same engine.

| Rule | Weight | Alone |
|---|---|---|
| `web-known-malicious-domain` | 100 confirmed | **MALICIOUS** |
| `web-known-suspicious-domain` | 30 medium | SUSPICIOUS |
| `web-userinfo-credentials` | 30 medium | SUSPICIOUS |
| `web-embedded-domain-in-subdomain` | 30 medium | SUSPICIOUS |
| `web-suspicious-executable-path` | 30 medium | SUSPICIOUS |
| `web-excessive-subdomains` | 10 | LOW_RISK |
| `web-long-hostname` | 10 | LOW_RISK |
| `web-excessive-url-length` | 10 | LOW_RISK |
| `web-excessive-hyphens` | 10 | LOW_RISK |
| `web-excessive-encoding` | 10 | LOW_RISK |
| `web-unusual-port` | 10 | LOW_RISK |
| `web-punycode-hostname` | 5 informational | LOW_RISK |
| `web-ip-host` | 5 informational | LOW_RISK |
| `web-insecure-transport` | 5 informational | LOW_RISK |

### Why a new 10-point tier

The existing weak weight is 20, which equals the SUSPICIOUS floor — so a lone
weak signal shows an interstitial. That is right for a file (a bare `.exe`
deserves a flag) and wrong for a URL. Plenty of legitimate sites run on IP
addresses, odd ports, or long hostnames, and warning on any one of those would
train people to click straight through interstitials, which makes the real
warnings worthless.

At 10: one structural signal is LOW_RISK (allowed, recorded), two reach
SUSPICIOUS, seven reach HIGH_RISK.

### The invariant: structure alone never blocks

Enough structural signals can sum past 100 on their own. A long hyphenated
hostname on an odd port serving a `.exe` over HTTP reaches 100+ with no threat
intelligence at all — and that URL might be a perfectly ordinary internal build
server.

So **when no confirmed indicator fired, the score saturates at 99**, which is
the top of HIGH_RISK. The level and score stay consistent, every finding is
still reported, and the user gets a strong warning they can read and overrule
instead of a wall. `tests/webRisk.test.ts` pins this directly.

## Deception detection without a brand list

ATHOES does **not** ship a list of brand names, and does not claim a domain is
malicious because it contains one. Instead `web-embedded-domain-in-subdomain`
looks for a *structural* pattern: a TLD-like token inside the subdomain, so the
left-hand side of the hostname reads like one site while the registrable domain
is another.

- `www.paypal.com.attacker.test` → a bare `com` label in the subdomain
- `paypal-com.attacker.test` → a TLD-like token glued on with a hyphen

This is deterministic and brand-agnostic. It is also fallible — a legitimate
host really can have a label like `dev` or `app` — so it is weighted as
evidence needing corroboration, never as a verdict.

## Scheme and IP handling

`http:` is **not** malicious. It is recorded as a 5-point informational signal
(`web-insecure-transport`) that can combine with others; on its own an HTTP site
is LOW_RISK and loads normally.

Non-web schemes (`file:`, `data:`, `javascript:`, `chrome:`) are parsed and
recognized but never evaluated or acted on. The extension skips them entirely.

IP hosts (IPv4 and IPv6) are likewise contextual only, at 5 points. Self-hosted
services, routers, and development servers legitimately use them.

## Normalization

`desktop/scanner/urlAnalysis.ts` is pure: no clock, no randomness, no I/O. It
lowercases the hostname, removes a single trailing dot (matching the Phase 4
domain normalizer so an indicator can't match one form but not the other),
treats an explicitly-written default port as the default, and extracts scheme,
host, port, path, and the presence of query/fragment/userinfo.

It returns `null` rather than throwing on malformed input — this runs on
attacker-influenced strings.

## Web history and privacy

Migration **v5** adds `web_events`, storing **hostname and scheme only**.

Never stored: the path, the query string, the fragment, page content, or the
referrer. Paths and query strings routinely carry session tokens, search terms,
document titles, and account identifiers — things a security tool has no
business retaining. This is a protection log, not browsing history.

`CLEAN` navigations are not recorded at all. They are the overwhelming majority
of browsing, and logging them would turn this table into exactly the browsing
history it is designed not to be. History is bounded to 500 rows.

## API

| Route | Method | Auth | Notes |
|---|---|---|---|
| `/api/web/assess` | POST | token | Returns action + reasons. Reports `enabled: false` and takes no position when Web Protection is off. |
| `/api/web/history` | GET | token | Recent decisions; hostname-level only. |

Both are additive. Localhost binding, pairing-token auth, and
`chrome-extension://`-only CORS are unchanged, and there are tests asserting a
missing token, a wrong token, and a non-extension origin are all rejected.
Neither route exposes the indicator inventory.

## Web Protection toggle

With the toggle (or the master switch) off, `/api/web/assess` returns
`enabled: false` and makes no assessment at all — not "assessed and allowed",
but "did not assess". `/api/blocklist/domains` also serves an empty list, so
even a stale extension has nothing to block with. Both paths are tested.

## Extension permissions

Unchanged, and all still required: `downloads` (download blocking),
`webNavigation` (the navigation hook), `tabs` (`tabs.update` to show the
interstitial), `storage` (pairing token and cached list), `alarms` (refresh),
`notifications` (block notices). `host_permissions` remains `http://127.0.0.1/*`
only. Nothing was added for Phase 5.

## Limitations

- **Three seed indicators.** Domain intelligence is as small as it was in
  Phase 4; almost every real domain is unknown, and unknown never blocks.
- **Heuristics are circumstantial.** Every structural rule has legitimate
  counter-examples. That is why they are weighted low and capped below blocking.
- **No content inspection.** ATHOES judges the address, not the page. A
  compromised page on a reputable domain looks clean to it.
- **Main-frame navigations only.** Sub-frames, XHR, fetch, and WebSocket
  traffic are not assessed.
- **The interstitial is advisory.** A user can always continue; the choice is
  remembered for five minutes.
- **Offline mode is weaker**, by design — cached known-malicious domains only.
- **Typosquatting is not detected.** There is no edit-distance check against a
  brand list, because there is no brand list.
