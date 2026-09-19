# Local Threat Intelligence

## Read this first

**The indicator database ATHOES ships with is three test entries.** One EICAR
hash and two deliberately harmless test domains. It is not a malware database,
it provides no real-world coverage, and it is not antivirus-grade threat
intelligence.

What it *is*: a working, auditable pipeline that turns known indicators into
evidence for the Risk Engine, with a database that can hold a much larger local
indicator set later. A clean result from ATHOES means "nothing matched the
small local set and no heuristic fired" — not "this file is safe."

## What "local" means here

Everything happens on the machine. Answering a lookup never uploads a file, a
hash, or a URL anywhere. There is no remote feed, no cloud reputation service,
and no telemetry in this phase. The indicator table lives in the same SQLite
database as the rest of ATHOES.

## Indicator types

Two, deliberately:

| Type | Value | Matches |
|---|---|---|
| `sha256` | 64 lowercase hex characters | exact file content |
| `domain` | a normalized hostname | that host and its subdomains |

Each indicator carries a stable `id` (`${type}:${value}`), a `classification`
(`malicious` or `suspicious`), a `source` (`seed` / `user` / `import`), a
human-readable `reason`, an `enabled` flag, and created/updated timestamps.

There is no `clean` classification. Absence from the database means *unknown*,
which is a different thing from safe and never affects a file's score.

## Normalization rules

Every write and every lookup goes through the same functions, so each indicator
has exactly one canonical stored form. That is what makes lookups reproducible.

**SHA-256** — trim, lowercase, then require exactly 64 hex characters.
Everything else is rejected: SHA-1 and MD5 digests, truncated hashes, `0x`
prefixes, internal whitespace, non-hex characters. A malformed hash is refused
at write time and treated as "no match" at lookup time, never as a reason to
raise risk.

**Domain** — trim, lowercase, drop a single trailing dot (`evil.example.` and
`evil.example` are the same DNS name and must not become two indicators).
Then validate: at least two labels, each 1–63 characters of alphanumerics and
internal hyphens, 253 characters total at most.

Rejected on purpose: full URLs, paths, ports, embedded credentials, query
strings, whitespace, bare single labels like `localhost`, and IP addresses.
Accepting those would let arbitrary text become a blocking rule, which is how
a blocklist turns into an outage. Callers holding a URL should pass
`new URL(u).hostname`.

**Subdomain matching** walks parent domains most-specific-first — for
`login.secure.evil.example` it tries that, then `secure.evil.example`, then
`evil.example`, and stops at the first hit, so the most precise indicator wins.
The bare final label is never queried; matching a whole TLD is never the intent.

This is string-safe in a way a naive suffix check is not: an indicator for
`evil.example` does **not** match `notevil.example`.

## Seed indicators

| Type | Value | Why |
|---|---|---|
| `sha256` | `275a021b…fd0f` | EICAR standard antivirus test file |
| `domain` | `malware.testing.google.test` | Google Safe Browsing test domain (safe to visit) |
| `domain` | `athoes-test-malware.invalid` | ATHOES self-test placeholder |

EICAR is not malware — it is a 68-byte string the industry agreed every scanner
should flag, so detection can be verified without handling anything dangerous.

On startup ATHOES adds any missing built-in indicators, then imports whatever
`hash-blocklist.json` and `domain-blocklist.json` contain. Both steps only ever
add what is absent, so startup is idempotent. One honest caveat: an indicator
deleted from the database while still listed in a JSON file will be
re-imported, because those files are the shipped defaults.

## How it reaches the Risk Engine

```
file ──► SHA-256 ──► local intelligence lookup
                            │
                     match? ├── no  ──► no evidence at all
                            │
                            └── yes ──► ScanReason
                                             │
                    Phase 2 heuristics ──────┤
                                             ▼
                                   Phase 3 Risk Engine
                                             ▼
                      CLEAN / LOW_RISK / SUSPICIOUS / HIGH_RISK / MALICIOUS
```

The Risk Engine remains the single source of truth. Threat intelligence is an
*evidence producer*, not a second scoring system — it never decides a risk
level and never triggers an action directly.

| Classification | Rule id | Strength | Weight | Effect alone |
|---|---|---|---|---|
| `malicious` | `known-malicious-hash` | confirmed | 100 | MALICIOUS → quarantine |
| `suspicious` | `threat-intel-suspicious-hash` | medium | 30 | SUSPICIOUS → warn only |
| *no match* | — | — | 0 | nothing |

The malicious path deliberately reuses the **existing** `known-malicious-hash`
rule rather than introducing a parallel one, so Phase 3's deduplication and
weighting apply unchanged and a single hash match can never be counted twice.

## What "unknown" means

An unknown hash or domain produces **no evidence**. Not weak evidence, not an
informational note — nothing.

This is load-bearing. The local set is tiny, so nearly every real file and
nearly every real domain is unknown. Treating unknown as suspicious would flag
essentially every download and block essentially every site. A scan of an
unknown file scores exactly the same as a scan run against an empty database,
and there is a test asserting precisely that.

## Domains and web protection

The Chrome extension's blocking path is unchanged; it now reads its cached
domain list from indicators instead of a JSON file, and every block carries a
deterministic reason naming the indicator that matched.

The web-protection toggle is respected exactly as before: with it off,
`/api/blocklist/domains` serves an empty list and `/api/check-url` reports
nothing blocked.

Not done, and not planned here: no HTTPS interception, no certificate
handling, no packet inspection, no firewall rules, no access to cookies,
credentials, or browsing history. ATHOES compares a hostname to a local list.
That is the entire mechanism.

## Persistence and performance

Indicators live in the `threat_indicators` table, added by forward migration
**v4** alongside the existing tables — nothing existing is read, rewritten, or
dropped.

```sql
CREATE TABLE threat_indicators (
  id TEXT PRIMARY KEY,            -- `${type}:${value}`
  type TEXT NOT NULL,
  value TEXT NOT NULL,            -- always normalized
  classification TEXT NOT NULL,
  source TEXT NOT NULL,
  reason TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_threat_indicators_type_value ON threat_indicators(type, value);
CREATE INDEX idx_threat_indicators_enabled ON threat_indicators(type, enabled);
```

Every lookup is an indexed point query on `(type, value)`. Nothing scans the
table, and the indicator set is never loaded into memory, so a hash lookup
costs the same whether the database holds three indicators or three million.
A domain lookup costs one query per label in the hostname — a handful, bounded
by the name itself rather than by the size of the database.

The unique index on `(type, value)` is what makes duplicate handling safe:
importing the same indicator repeatedly updates one row instead of creating a
second that could be scored twice.

Writes use the same `node:sqlite` handle as the rest of the app — no second
database file, no additional native dependency.

## Auditability

Every match produces a human-readable reason carried verbatim into the evidence
trail and shown in the dashboard:

- `File hash matches a known threat: EICAR standard antivirus test file.`
- `Domain matched a local malicious-domain indicator: Google Safe Browsing test domain.`

No model is involved in any part of the decision. Given the same database and
the same input, the result is always identical.

## Limitations

- **Three seed indicators.** Not a malware database. Say so out loud.
- **Exact hashes only.** No fuzzy, import, or section hashing, so a single
  changed byte defeats a hash indicator entirely. Phase 2's heuristics exist
  precisely because hash matching alone is brittle.
- **No remote feed.** Nothing updates automatically; the set only grows by
  editing the local blocklist files or adding indicators through ATHOES.
- **Domain indicators are exact-or-parent.** No wildcards in the middle of a
  name, no URL-path rules, no IP or ASN indicators.
- **Re-import caveat.** An indicator removed from the database but still
  present in a JSON blocklist file comes back on the next start.
- **No verification of indicator provenance.** Anything written into the local
  blocklist files is trusted; there is no signing on the seed data.
