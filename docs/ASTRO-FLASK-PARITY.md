# Astro and Flask feature parity audit

Status: in progress
Baseline: `main` at `4efd985`
Scope: user-visible Flask dashboard workflows and their Astro + React replacements. API behavior and Python/Rust differences are tracked separately in [API-CONTRACT.md](API-CONTRACT.md) and [REFERENCE-PARITY.md](REFERENCE-PARITY.md).

## Matrix

| Feature | Flask behavior and source | Astro + React counterpart | Parity | Remaining work / evidence needed |
|---|---|---|---|---|
| Dashboard, navigation, responsive layout, theme | `/` renders `templates/index.html`; `static/dashboard.css` provides the responsive dashboard and `dashboard.js` drives navigation/theme | `DashboardShell.jsx`, `global.css`, Astro `/` page | Replaced | Verify all routes at desktop/mobile sizes, keyboard navigation, and theme persistence in browser tests |
| Backend connection and capabilities | Flask connects to the selected Python runtime; `api/v1/formats`, `api/v1/jobs`, `healthz` report capabilities/state | `DashboardShell.jsx` loads the shared adapter catalog and job snapshots; base API URL is set at build time | Partial | Explicitly document supported connection configuration and verify mismatch, offline, and reconnect behavior |
| Hash identification | `/identify` and `/api/v1/identify`; UI presents heuristic candidates and ambiguity | Hash analysis panel calls `adapter.identify` | Implemented | Regression cases for empty, ambiguous, recognition-only, and malformed input |
| Digest calculation | `/api/v1/hash`; format catalog controls supported algorithms | Hash analysis panel calls `adapter.hash`, with optional salt | Implemented | Verify representative raw and salted vectors through the UI |
| Single-target dictionary audit | `/crack` accepts hash, algorithm, wordlist, workers, mutation rules and optional salt | Python live-session form plus generic Audit Jobs form | Partial | Audit Python form validation and each mutation/salt/worker path; check Rust capability restrictions and error display |
| Single-target brute force and estimate | `/estimate` previews keyspace; `/crack` supports charset, min/max length, budget, and workers | `PythonSession.jsx` estimates keyspace, auto-fits budget and submits bounded controls | Partial | Confirm parity for backend-selected algorithms and progress/estimate edge cases |
| Mixed hashlist audit | `/hashlist`, hashlist upload, multi-target progress/results, checkpoint save/restore | Python session supports saved hashlist and candidate list; Rust Audit Jobs supports capability-gated hashlist jobs | Partial | Test mixed formats, malformed rows, empty lists, limits, and hashlist checkpoint recovery in both backends |
| Local wordlist/hashlist upload | `/upload/<kind>` stores uploaded text in trusted dashboard upload storage | `Wordlists.jsx` imports local UTF-8 text and can save to server library | Partial | Ensure uploaded hashlist has a clear path into Python and Rust workflows; test size, encoding, comments, and blank lines |
| Saved wordlist library | Flask wordlist root resolution supports configured locations and names | `Wordlists.jsx` + `/api/v1/wordlists` list/load/save/delete; changes now refresh Python-session selectors | Implemented | Test persistence and behavior across Python/Rust when sharing configured app-data directory |
| Mutation candidate expansion | Flask dictionary rules and capped candidate expansion | `MutationWorkspace.jsx` calls shared `/api/v1/mutate`, previews results and transfers candidates to Rust jobs | Partial | Verify all legacy rule combinations, cap behavior, and transfer into Python session workflow |
| Live progress and controls | `/status`, `/pause`, `/resume`, `/stop`; browser polling and checkpoint indicators | `PythonSession.jsx` polls session, reports metrics, and exposes pause/resume/stop | Partial | Browser regression for state transitions, poll failures, cancellation, terminal states, and stale checkpoints |
| Checkpoint recovery | `/checkpoint`, `/resume-checkpoint`, `/discard-checkpoint`; persistent single/hashlist checkpoint metadata | Python session checkpoint actions; Rust job checkpoint retrieve/resume with exact ordered candidates | Partial | Validate interrupt/restart, mismatched inputs, discard, and both backends' checkpoint semantics |
| Audit history, filters, stats, exports, clear | `/history`, `/stats`, `/history/export`, `/history/export.json`, `/history/clear` | `AuditHistory.jsx` reads filtered records/stats, exports CSV/JSON, clears history | Implemented | Regression for filters, spreadsheet-safe CSV, pagination/limits, active-job clear rejection |
| Encrypted recovered values and unlock | Python encryption configuration and history passphrase handling | `AuditHistory.jsx` uses in-memory unlock token, redacts by default, explicit reveal/export opt-in | Implemented | Test wrong passphrase, expiry, lock, page close, and export redaction |
| Analytics and reports | `/reports` plus recent history statistics and time-series | `Analytics.jsx` requests 7/30/90-day reports | Implemented | Validate empty periods, backend errors, and date boundaries |
| Benchmark | `/benchmark` with bounded algorithm/duration selection | `Benchmark.jsx` uses Python `/benchmark` or Rust `/api/v1/benchmark` | Implemented | Test backend-specific unsupported algorithms, duration bounds, and no audit-history side effects |
| Format catalog and operation limits | `/api/formats`, `/api/v1/formats` describe identification, hashing, candidate-search, and hashlist support | Adapter normalizes server catalog; forms gate behavior by capabilities | Partial | Verify each visible operation is capability-gated consistently on Python and Rust |
| Changelog | `/changelog` reads canonical repository changelog | Astro `/changelog` page | Implemented | Verify packaged app route and links |
| Settings and security | Launch-time config covers host, auth, encryption, paths, and backend service settings; no interactive settings route exists in Flask | Astro security panel explains session handling; runtime settings remain backend/launch configuration | Equivalent surface | Document supported configuration and avoid suggesting settings can be edited in-app |
| Upload validation and errors | Flask upload endpoint enforces allowed kinds, size and safe destination | Browser parsing and server wordlist API each validate inputs separately | Partial | Verify no path/name trust boundary is bypassed and report upload rejection clearly |

## Route inventory

The legacy HTML routes still present in `hashcrypt/webapp.py` are `/`, `/changelog`, `/estimate`, `/identify`, `/crack`, `/hashlist`, `/checkpoint`, `/resume-checkpoint`, `/discard-checkpoint`, `/pause`, `/resume`, `/stop`, `/status`, `/benchmark`, `/api/formats`, `/stats`, `/reports`, `/history`, `/history/clear`, `/history/export.json`, and `/history/export`. The application also serves Astro assets and compatibility APIs. Their continued presence does not by itself establish frontend parity; the matrix maps the user workflows to the new frontend.

## Acceptance evidence still required

- Playwright coverage of each major workflow, including failures and empty states.
- Python and Rust API contract checks for operations exposed by both backends.
- Full Python test suite and Rust tests after frontend changes.
- Build, type checks, lint checks (where configured), and packaged-runtime smoke checks.
- A final manual comparison of the matrix against Flask controls and route behavior before removing the legacy template fallback.
