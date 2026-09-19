# The ATHOES Risk Engine

Phase 3 introduced a single, central decision layer. Before it, each scanner
attached a `severity` to its findings and a two-line rule collapsed those into
one of three verdicts. Now every scanner's output flows through one engine that
produces an explainable classification.

```
hash · filename · heuristics · PE · script · archive
                      |
                  ScanReason[]            (unchanged, Phase 2 detail preserved)
                      |
              +---------------+
              |  Risk Engine  |           desktop/risk/engine.ts
              +---------------+
                      |
   riskLevel · score · confidence · evidence[] · sources[] · recommendedAction
                      |
      existing response pipeline (quarantine, notifications, dashboard, API)
```

The engine is **pure and deterministic**. No clock, no randomness, no network,
no model. The same evidence always produces the same score, level and
confidence. Nothing in the security decision involves an LLM.

The engine **classifies only — it never acts.** `recommendedAction` is
advisory. Whether a file is actually quarantined is still decided solely by
`downloadsWatcher.ts`, gated on `protectionEnabled && downloadProtectionEnabled`.
There is deliberately only one place in the codebase that can quarantine a file.

## The five risk levels

| Level | Meaning | Response |
|---|---|---|
| `CLEAN` | Nothing found | allow |
| `LOW_RISK` | Informational findings only | allow + record |
| `SUSPICIOUS` | One or two weak/medium indicators | warn + record |
| `HIGH_RISK` | Three or more independent warnings | strong warning + record |
| `MALICIOUS` | At least one confirmed indicator | quarantine (existing behavior) |

## Scoring philosophy

Each rule contributes a weight. Weights sum to a score, and the score maps to a
level through fixed boundaries. Two principles shape the numbers:

1. **A confirmed indicator is sufficient on its own.** A known-bad hash, an MZ
   header hiding behind a `.pdf`, a double-extension masquerade — none of these
   need corroboration.
2. **Weak indicators need company.** A bare `.exe` is worth noting, not
   quarantining. Three independent weak signals from different layers are worth
   considerably more than three restatements of the same one.

### Weights

The bands are aligned with the pre-Phase-3 severity levels **on purpose**:

| Strength | Weight | Was | Rules |
|---|---|---|---|
| `confirmed` | 100 | `critical` | `known-malicious-hash`, `double-extension-masquerade`, `content-type-mismatch`, `suspicious-script-pattern`, `pe-injection-api-combo`, `archive-too-many-entries`, `archive-too-large`, `archive-suspicious-compression-ratio` |
| `medium` | 30 | `warning` | `pe-suspicious-imports`, `macro-enabled-document` |
| `weak` | 20 | `warning` | `executable-extension`, `pe-high-entropy-section`, `pe-possible-packing` |
| `informational` | 5 | `info` | `pe-signed`, `pe-unsigned`, `pe-overlay-data`, `pe-timestamp-anomaly`, `pe-too-large-to-analyze`, `archive-unreadable`, `archive-too-large-to-read` |

A rule id that is not in the catalogue falls back to a weight derived from the
emitting scanner's own severity, so a rule added in a later phase scores
sensibly even if nobody registers it here.

### Score boundaries

```
    0        CLEAN        no evidence at all
    1 -  19  LOW_RISK     informational findings only
   20 -  69  SUSPICIOUS   one or two weak/medium indicators
   70 -  99  HIGH_RISK    three or more independent warnings
  100 +      MALICIOUS    at least one confirmed indicator
```

Two deliberate choices:

- The `SUSPICIOUS` floor equals the weak weight (20) so a single weak indicator
  lands there. This preserves pre-Phase-3 behavior for a bare `.exe`.
- The `HIGH_RISK` floor of 70 sits just above two medium indicators (60), so
  reaching it genuinely requires a third independent signal.

### Why the bands line up with the old severities

This is the guarantee that makes Phase 3 a pure addition. Because weight bands
mirror severity bands, collapsing the five levels back to three
(`verdictFromRiskLevel`) reproduces the original rule exactly:

> any `critical` ⇒ malicious, else any `warning` ⇒ suspicious, else clean

`tests/riskEngine.test.ts` asserts this equivalence over every combination of
up to three severities, and again over the real rule catalogue. **No file that
was quarantined before Phase 3 stops being quarantined.**

## Evidence model

Each finding is normalized into:

| Field | Meaning |
|---|---|
| `id` | Stable rule identifier (the original `ScanReason.code`) |
| `source` | `hash` · `filename` · `heuristic` · `pe` · `script` · `archive` |
| `subject` | What the rule fired against — the file, or an archive entry path |
| `message` | The original human-readable text, preserved verbatim |
| `strength` | `informational` · `weak` · `medium` · `confirmed` |
| `weight` | Catalogue weight before dedup |
| `effectiveWeight` | Weight actually added to the score |
| `counted` | False when folded into an earlier identical indicator |
| `metadata` | Currently the original severity |

**Nothing is discarded.** Every `ScanReason` survives as an `Evidence` item with
its message intact, so the dashboard and notifications keep the full Phase 2
detail. Dedup only affects whether an item contributes to the score.

## Deduplication

The dedup key is `(rule id, subject)`.

- **Exact repeats contribute nothing.** `checkScriptContent` emits one reason
  per matching regex, all with the same code against the same file. A script
  matching four downloader patterns scores 100, not 400 — it is one underlying
  characteristic described four ways. All four messages are still shown.
- **The same rule on different subjects gets diminishing returns.** The first
  hit counts in full, each later hit at half weight, and the per-rule total is
  capped at twice the base weight. A zip with ten masquerading entries produces
  ten pieces of evidence but scores 200, not 1000 — enough to be MALICIOUS,
  not enough for one archive to dominate an unbounded amount of score.

## Confidence model

Confidence describes **corroboration, not probability.** It makes no
statistical claim, and it never gates quarantine — it is recorded and displayed
only.

| Confidence | When |
|---|---|
| `HIGH` | A confirmed indicator fired, or three or more independent sources agree |
| `MEDIUM` | Two independent sources agree, or a single source produced a medium-strength indicator, or nothing at all was found |
| `LOW` | A lone weak indicator, or informational findings only |

"Nothing found" is `MEDIUM` rather than `HIGH` on purpose. ATHOES has known
coverage gaps — no 7z/RAR, no certificate-chain validation, no cloud
intelligence, no behavioral analysis. A clean result is a statement about what
ATHOES checked, not a guarantee about the file.

## Response mapping

| Level | `recommendedAction` | Legacy `verdict` | What actually happens |
|---|---|---|---|
| `CLEAN` | `ALLOW` | `clean` | recorded, file untouched |
| `LOW_RISK` | `ALLOW_AND_RECORD` | `clean` | recorded, file untouched |
| `SUSPICIOUS` | `WARN` | `suspicious` | recorded, notification, file untouched |
| `HIGH_RISK` | `WARN_STRONGLY` | `suspicious` | recorded, notification, file untouched |
| `MALICIOUS` | `QUARANTINE` | `malicious` | existing quarantine path |

The `verdict` column is retained and derived, because it is what notifications,
the activity badge, the quarantine gate and the Chrome extension all still read.
`riskLevel`, `riskScore` and `confidence` are **added** alongside it — the API
and IPC payloads gained fields and broke none.

## Database

Migration **v3** adds three nullable columns to `scans`:

```sql
ALTER TABLE scans ADD COLUMN riskLevel  TEXT;
ALTER TABLE scans ADD COLUMN riskScore  INTEGER;
ALTER TABLE scans ADD COLUMN confidence TEXT;
CREATE INDEX idx_scans_riskLevel ON scans(riskLevel);
```

They are nullable on purpose. Scan history recorded before Phase 3 has no
assessment, and back-filling a level or score for those rows would be inventing
data. A `NULL` means "scanned before the Risk Engine existed", and the dashboard
renders nothing for it rather than a fabricated number.

## Known limitations

- Confidence is a corroboration heuristic, not a calibrated probability.
- Weights are informed judgement, not empirically tuned against a labelled
  corpus. They are documented and centralized precisely so they can be revised.
- `HIGH_RISK` is reachable but conservative. Because every pre-Phase-3
  `critical` rule maps to `confirmed`, the interesting scoring happens below
  the MALICIOUS line. Moving individual rules off `confirmed` into a genuinely
  weighted model is a deliberate follow-up, not an accident of this phase.
- The engine can only be as good as the evidence it receives. Its coverage gaps
  are the scanners' gaps: no 7z/RAR/tar, no Authenticode chain validation, and
  a threat-intelligence blocklist that is currently a local stub.
