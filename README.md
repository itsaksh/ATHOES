# ATHOES

**A local-first Windows security application.** Scans downloads, checks files and
sites against a local threat-intelligence database, quarantines what it judges
malicious, and — crucially — shows you exactly why it reached every verdict.

Built with Electron, React, TypeScript and SQLite, plus a Chrome MV3 extension
that talks to the desktop app over `127.0.0.1` only.

```
Status      12 phases, 11 complete + visual overhaul in progress
Tests       640 passing across 26 files
Code        ~23,300 lines tracked (9,400 of them tests)
Network     none. No cloud, no telemetry, no remote AI, no account
Platform    Windows 11 / 10
```

---

## Table of contents

- [What ATHOES actually is](#what-athoes-actually-is)
- [The design thesis](#the-design-thesis)
- [Features](#features)
- [Screenshots](#screenshots)
- [Install](#install)
- [Installing the Chrome extension](#installing-the-chrome-extension)
- [Trying it safely](#trying-it-safely)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Project structure](#project-structure)
- [Development](#development)
- [Strengths](#strengths)
- [Limitations](#limitations--read-this-one)
- [Roadmap](#roadmap)
- [Disclaimer](#disclaimer)

---

## What ATHOES actually is

Most consumer security tools tell you a file is dangerous and leave it there.
ATHOES is built around the opposite instinct: **every verdict is traceable to
the evidence that produced it, and the app says plainly when it does not know.**

Open any flagged file and you get the exact rules that fired, how much each one
contributed to the score, which detection layer produced it, and a timeline of
what happened to the file afterwards. When the stored evidence contradicts a
recorded verdict, ATHOES refuses to re-assess it and reports `UNKNOWN` rather
than guessing — because quietly showing `CLEAN` for a file once recorded as
malicious is worse than admitting uncertainty.

### The posture

ATHOES is deliberately *defensive*. It never executes a suspect file, never
reaches onto the network, and never acts on anything it cannot evidence. It
observes, judges on recorded evidence, isolates what it judges malicious, and
explains itself. Every capability that would have made it more aggressive —
process termination, firewall control, traffic interception — was considered
and explicitly excluded.

---

## The design thesis

Four rules shaped every phase. They are worth stating because they explain
decisions that would otherwise look like missing features.

**1. One scoring authority, forever.** A single deterministic Risk Engine
produces every verdict. Analytics, reports and the AI analyst all *read* its
output; none of them may score anything. Automated guards in the test suite
fail the build if any of those layers imports the engine or re-derives a risk
level.

**2. Deterministic, not probabilistic.** The same evidence always produces the
same score, level and confidence. No clock, no randomness, no model in the
decision path. You can replay a verdict and get the same answer.

**3. Evidence or silence.** If ATHOES did not record something, no layer may
invent it. The AI analyst has a dedicated vocabulary for this — statements are
tagged `OBSERVED`, `INTERPRETATION` or `UNKNOWN`, and "not available in ATHOES
evidence" is a first-class answer.

**4. Local-first is a boundary, not a preference.** There is no cloud service,
no telemetry, no remote model, no account. A Phase 10 experiment added an
optional external AI provider; it was audited and **deleted** rather than
shipped, because it contradicted the boundary the other ten phases enforced.

---

## Features

### File protection
- Watches the Downloads folder and scans new files automatically
- SHA-256 hashing against a local indicator database
- PE (executable) analysis — suspicious import combinations, section entropy and
  packing indicators, overlay data, timestamp anomalies, and whether an
  Authenticode signature is present
- Script heuristics for downloader and obfuscation patterns
- ZIP archive inspection, including nested entries, entry counts and
  compression-ratio anomalies
- Filename checks — double-extension masquerading, extension/content-type
  mismatch, and directly executable types
- Macro-enabled Office documents flagged by extension
- A 35-rule catalogue with evidence de-duplication and diminishing returns, so
  one file matching four variants of the same pattern does not score four times

### Risk Engine
Five levels — `CLEAN`, `LOW_RISK`, `SUSPICIOUS`, `HIGH_RISK`, `MALICIOUS` — with
a score, a confidence rating, per-item evidence, and an advisory recommended
action. Confidence reflects *corroboration*, not probability, and never gates
quarantine. "Nothing found" is deliberately `MEDIUM` confidence, not `HIGH`,
because a clean result describes what ATHOES checked, not what exists.

### Quarantine
Files judged malicious are moved to an isolated store and neutralised. Current
state is derived from the quarantine table and an append-only action log, never
from a historical flag — so restored and deleted files report accurately
instead of showing "Quarantined" forever.

### Web protection
A Chrome MV3 extension asks the desktop app about navigations. Domain
indicators plus URL-structure heuristics — credentials embedded in the URL,
punycode and IP-literal hosts, a known domain buried in a subdomain, excessive
subdomains or encoding, unusual ports, insecure transport. A saturation cap
prevents structural signals alone from ever reaching a blocking verdict, so a
merely unusual-looking URL cannot be blocked without corroborating evidence.

**Privacy:** ATHOES stores a **hostname and scheme** for sites it flags. Never
full URLs, paths, query strings, fragments, or browsing history. Sites that pass
cleanly are not recorded at all.

### Incident investigation
Per-incident evidence ledger, timeline, and relationships. Relationships are
only ever exact matches ATHOES actually persisted — same hash, same path, same
hostname. Events that merely happened nearby in time appear in a separate
"temporal context" section with its own disclaimer, so coincidence is never
rendered as causation.

### Analytics
Risk distribution, 30-day trends, detection-reason breakdowns, quarantine
states, web activity and threat-intel match counts, over four time ranges.

### AI Security Analyst
Explains incidents and summarises periods in plain language. It runs **entirely
on your device** with no model, no API key and no network — a deterministic
narration layer over the evidence. It cannot change any security decision, and
the result type has no field capable of expressing one.

### Security reports
Five report types (Security Overview, Threat Activity, Quarantine Activity, Web
Protection, Incident Summary) exportable to **Markdown or JSON** through a
native save dialog. The report is rebuilt in the main process at export time;
the renderer never supplies file content or a path.

---

## Install

There are two ways to get ATHOES. **Most people want the installer.**

### Option 1 — Windows installer (no setup needed)

1. Go to the **[Releases page](https://github.com/itsaksh/ATHOES/releases/latest)**
   and download **`ATHOES-Setup.exe`**
   ([direct download](https://github.com/itsaksh/ATHOES/releases/latest/download/ATHOES-Setup.exe)).
2. Double-click it and follow the installer. It installs for your user account
   only, so it does not ask for administrator rights. You can change the install
   folder, and it adds a Desktop and Start Menu shortcut.
3. Launch **ATHOES** from the shortcut.

> **Windows may show "Windows protected your PC".** The installer is not
> code-signed (a signing certificate costs money and this is a free project), so
> SmartScreen warns about any unsigned app. Click **More info**, then
> **Run anyway**. You can inspect the full source in this repository, or build
> the installer yourself (see below) if you would rather not trust a download.

Nothing else is required. You do **not** need Node.js, Git or npm.

ATHOES keeps running in the system tray when you close the window, so it keeps
protecting your Downloads folder. Right-click the tray icon and choose **Quit ATHOES** to exit completely.

### Option 2 — Clone and run from source

For developers, or if you want to read and change the code.

**Requirements:** Windows 10/11, [Node.js](https://nodejs.org) **22.5 or newer**
(the store uses `node:sqlite`), and Git.

```bash
git clone https://github.com/itsaksh/ATHOES.git
cd ATHOES
npm install
npm start
```

`npm start` builds everything and launches the app. On first run ATHOES creates
its database, seeds the threat-intelligence indicators and generates a pairing
token for the browser extension.

To build the installer yourself:

```bash
npm run dist:win
```

The result is `release/ATHOES-Setup.exe`.

| Command | What it does |
|---|---|
| `npm start` | Build and run the app |
| `npm run dev` | Dev mode: Vite hot reload, TypeScript watch, DevTools |
| `npm test` | Run the full test suite (640+ tests) |
| `npm run build` | Build the main process and the renderer |
| `npm run dist:win` | Build the Windows installer |

### Where your data lives

| How you run it | Data folder |
|---|---|
| Installed with the installer | `%APPDATA%\ATHOES` |
| Cloned, `npm start` / `npm run dev` | `desktop/data/` inside the repository |

Either way the database, quarantine store and pairing token stay on your
machine and are never uploaded.

---

## Installing the Chrome extension

Web protection needs the extension paired with the running desktop app.

**1.** Start ATHOES and leave it running. The extension talks to it on
`127.0.0.1:8765`.

**2.** Open `chrome://extensions` and switch on **Developer mode** (top right).

**3.** Click **Load unpacked** and pick the extension folder:

| If you installed with the installer | Pick this folder |
|---|---|
| Default location | `%LOCALAPPDATA%\Programs\ATHOES\resources\extension` |
| A different install folder | `<your install folder>\resources\extension` |
| If you cloned the repo | the `extension/` folder in the repository |

**4.** In ATHOES, open **Settings**, find **Chrome extension pairing**, and click
**Copy token**.

**5.** Click the ATHOES icon in Chrome's toolbar (pin it from the puzzle-piece
menu if you do not see it), paste the token, leave the port at `8765`, and press
**Pair**.

The popup then shows protection status and recently blocked sites. If it says
ATHOES is not responding, the desktop app is not running. Start it and press
**Retry**.

> The extension asks for access to `http://127.0.0.1/*` only. It cannot talk to
> any other host. It is loaded unpacked, so it is not on the Chrome Web Store.
> It is a standard Manifest V3 extension and was developed and tested in Google
> Chrome; other Chromium browsers should work but have not been tested.

---

## Trying it safely

To see a real detection without touching actual malware, use the **EICAR test
file** — an industry-standard harmless string every scanner recognises.

Create a file containing exactly this, save it as `eicar-test.com` in your
Downloads folder, and watch ATHOES catch it:

```
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

Your existing antivirus will likely grab it first — that is the test working as
designed. You can also use **Settings → Scan a file** to scan anything manually,
which is read-only and never opens or executes the file.

---

## Screenshots

All screenshots use made-up demo data: invented file names, `.example`
hostnames and a "Demo" user. No real files or browsing are shown.

**Dashboard** — what ATHOES scanned and what it found

![Dashboard](docs/screenshots/01-dashboard.png)

**File Safety Center** — every scanned file with its risk level, searchable and filterable

![File Safety Center](docs/screenshots/02-files.png)

**Investigation** — the evidence and timeline behind a verdict

![Investigation](docs/screenshots/03-investigation.png)

**Analytics** — risk distribution and activity over time

![Analytics](docs/screenshots/04-analytics.png)

**Reports** — five report types, exportable to Markdown or JSON

![Reports](docs/screenshots/05-reports.png)

**AI Analyst** — plain-language explanations, fully offline

![AI Analyst](docs/screenshots/06-ai-analyst.png)

**Quarantine** — isolated files, restore or delete

![Quarantine](docs/screenshots/07-quarantine.png)

---

## Architecture

```
                   Chrome MV3 extension
                            │  token-authenticated, 127.0.0.1 only
                            ▼
   Downloads watcher ──► Scanners ──► RISK ENGINE ──► SQLite (WAL)
   (chokidar)            hash / PE      the only          scans
                         script /       scoring           quarantine
                         archive /      authority         web_events
                         filename                         action_events
                                                          threat_indicators
                                              │
                      ┌───────────────────────┼───────────────────────┐
                      ▼                       ▼                       ▼
                Incidents (P7)         Analytics (P9)          Reports (P11)
                      │                       │                       │
                      └───────────► AI Analyst (P10) ◄────────────────┘
                                   local · offline · read-only
                                              │
                                     20 allowlisted IPC channels
                                              ▼
                                    React renderer (sandboxed)
```

Everything below the Risk Engine **reads**. Analytics, incidents, reports and
the analyst consume stored verdicts; none of them can write security state or
score anything. This is enforced by tests, not convention.

### Phases

| Phase | What it added |
|---|---|
| 1 | Secure foundation — SQLite store, versioned migrations, IPC allowlist |
| 2 | Advanced file protection — PE, script and archive analysis, notifications |
| 3 | Unified Risk Engine — 5 levels, deterministic scoring, evidence dedup |
| 4 | Local threat intelligence — SHA-256 and domain indicators |
| 5 | Safe web protection — URL analysis, saturation cap, hostname-only privacy |
| 6 | Download & File Safety Center — filtering, search, risk detail |
| 7 | Incident investigation — evidence, timelines, explicit relationships |
| 8 | Quarantine state & reliability — derived state, atomic writes |
| 9 | Security analytics — distributions, trends, bounded aggregation |
| 10 | AI Security Analyst — local, offline, explanation-only |
| 11 | Security reports — five types, Markdown/JSON export |
| 12 | Visual overhaul — design system landed; screen redesigns in progress |

---

## Security model

### What ATHOES deliberately does **not** do

No cloud backend. No telemetry. No remote AI. No account. No arbitrary command
execution. No process killing. No firewall or packet interception. No kernel
drivers. No HTTPS/TLS interception. No Defender or third-party AV manipulation.
No credential, cookie, password, form-data or browser-history collection. It
**never executes a scanned file.**

These are not gaps — each was an explicit constraint in the phase that could
have added it.

### Renderer isolation

`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`. The
renderer reaches the main process through exactly **20 allowlisted IPC
channels** and nothing else — no raw `ipcRenderer`, no Node, no filesystem, no
database handle. The exposed API object is frozen and non-configurable, so page
script cannot tamper with it.

File paths and quarantine locations never reach the renderer. Report exports
rebuild server-side and write only to a path chosen in a native save dialog.

### Local API

Binds `127.0.0.1:8765` only. Every request requires the pairing token, which is
generated locally and rotatable from Settings. Routes are a fixed set under
`/api/`.

### Untrusted input

File names, archive entries and hostnames are attacker-controlled and treated
as such: stripped of control characters and bidirectional overrides, bounded in
length, escaped on render. `dangerouslySetInnerHTML` appears nowhere in the
codebase.

---

## Project structure

```
desktop/            Electron main process
  risk/             THE Risk Engine — the only scoring authority
  scanner/          hash, PE, script, archive, filename, URL analysis
  intel/            local threat-intelligence database
  watcher/          Downloads folder watcher (chokidar)
  incident/         incident projection + quarantine state derivation
  analytics/        pure aggregation over stored verdicts
  analyst/          local AI analyst (context builder, provider, validator)
  reports/          report building, rendering, export
  database/         SQLite store + versioned migrations (schema v6)
  api/              localhost HTTP API for the extension
  ipc/              IPC handlers, one module per feature
  shared/           sanitisation shared across features
renderer/           React UI
  theme.css         design tokens — the single source of visual truth
  icons.tsx         hand-authored icon set
  components/       screens and shared UI
extension/          Chrome MV3 extension
tests/              26 files, 640 tests
```

---

## Development

```bash
npm run dev     # Vite HMR + TypeScript watch + Electron with DevTools
npm test        # full suite
npm run build   # tsc (main) + vite build (renderer)
npx tsc -p desktop/tsconfig.json --noEmit    # main-process typecheck
npx tsc -p tsconfig.json                     # renderer + tests typecheck
```

### Testing philosophy

Roughly **40% of the codebase is tests**, and a large share of them are
*architectural guards* rather than behaviour tests. They assert things like:

- the analytics, reports and analyst layers never import the Risk Engine
- there is exactly one quarantine-state derivation in the repository
- the analyst layer contains no network, filesystem or process access
- no raw colour, named colour or off-grid measurement exists outside the
  design tokens
- `quarantinePath` never reaches the renderer
- no module reads an environment variable to reach a different provider

These catch architectural drift that type-checking cannot.

---

## Strengths

**Verdicts you can audit.** Every classification decomposes into the rules that
produced it, their individual weights, and which layer detected them. Very few
consumer tools show this.

**Genuinely private.** Nothing leaves the machine. No account, no telemetry, no
cloud lookups — including hash lookups, which most scanners send upstream.

**Honest about uncertainty.** `UNKNOWN` is a real state with its own handling,
not a fallback to `CLEAN`. The analyst is structurally incapable of inventing
evidence.

**Architecturally disciplined.** One scoring authority, enforced by tests. Ten
phases of feature work without a second risk system appearing — a failure mode
most security codebases eventually hit.

**Deterministic and replayable.** Same evidence, same verdict, every time.

**Fast and light.** Local SQLite in WAL mode, bounded queries, pure in-memory
aggregation. No background network traffic.

---

## Limitations — read this one

ATHOES is a learning-oriented security tool and a portfolio project. It is
**not** a replacement for commercial antivirus, and the honest list matters more
than the feature list.

**Signature-based and heuristic only.** No behavioural analysis, no sandboxing,
no emulation, no memory scanning. Novel or obfuscated malware that does not
match a known hash or trip a heuristic will pass as clean.

**The bundled threat intelligence is a seed, not a feed.** It ships with a small
number of indicators (including EICAR) and grows only from what you add. There
is no subscription, no automatic update, no vendor feed. This is the direct cost
of the no-cloud boundary.

**Limited format coverage.** ZIP archives are inspected; **7z, RAR and tar are
not**. PE analysis detects whether an Authenticode signature is *present* but
does **not validate the certificate chain**, so a signed file is not verified as
genuinely signed. Macro-enabled Office documents are flagged **by extension
only** — the macro content itself is never parsed.

**Watches one folder.** Real-time protection covers the Downloads folder, not
the whole filesystem. Everything else is manual scanning.

**No real-time process or memory protection.** Once a file executes, ATHOES has
no visibility. It is a pre-execution gate, deliberately.

**Windows only.** Nothing in the architecture forbids other platforms, but the
packaging, paths and testing are Windows-specific.

**Web protection needs the extension.** Chromium browsers only, loaded
unpacked in developer mode — it is not on the Chrome Web Store. Protection stops
if the desktop app is not running.

**The AI analyst is not a language model.** It is deterministic template
narration over recorded evidence. It is labelled as such in the UI and will not
answer free-form questions the way a chatbot would. That was the trade for
keeping it fully offline.

**The visual redesign is incomplete.** Phase 12 has landed its design system
(dark theme, tokens, icons) but only 1 of 12 stages. The layout is still the
earlier structure wearing a new palette.

**Not independently audited.** No third-party security review, no formal
verification. Treat the security claims as documented intent backed by tests,
not as certification.

---

## Roadmap

**Phase 12 — visual overhaul** (in progress). Stage 1 shipped the design token
system, icon set and accessibility foundation. Remaining stages: component
primitives, the app shell with grouped navigation, a protection-status
centrepiece on the Overview, per-screen redesigns, motion, and desktop polish at
125% and 150% display scaling.

Candidates after that: broader archive support, scheduled scans, multi-folder
watching, and an indicator-import format so users can bring their own
intelligence without a cloud service.

---

## Disclaimer

ATHOES is provided as-is, for educational and personal use. It is **not** a
certified security product and should not be your only defence. Keep Microsoft
Defender or your preferred antivirus enabled — ATHOES is designed to sit
alongside them, never to replace them.

Nothing in this project disables, modifies or interferes with other security
software.
