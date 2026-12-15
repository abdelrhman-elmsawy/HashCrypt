# HashCrypt frontend

The dashboard is an Astro + React + Tailwind application built as static files and served by the optional Flask application. Flask remains the same-origin API/backend and legacy API routes are retained where the Astro migration still needs them.

## Requirements

- Node.js 22.23.4 or newer
- npm 10.9 or newer

## Development

From this directory, install the exact dependency tree recorded in `package-lock.json`, then start the dev server:

```bash
npm ci
npm run dev
```

When intentionally changing frontend dependencies, use `npm install` and commit the updated `package-lock.json` with the manifest. CI uses `npm ci` to keep installs reproducible.

Astro serves the preview at `http://127.0.0.1:4321`.

## Production build

```bash
npm run build
npm run preview
```

The build is written to `frontend/dist/`. Run `python packaging/install_frontend.py` from the repository root to stage production files under `hashcrypt/static/astro/` for Python wheels and portable bundles.

## Browser tests

Install the Playwright Chromium browser once:

```bash
npx playwright install chromium
npm run test:e2e
```

The browser suite covers desktop/mobile navigation, overview rendering, Python live-session progress and controls (including brute-force estimates, auto-fit, worker limits, and mutation-rule submission), the shared Python/Rust benchmark workspace, capability-driven Audit History algorithm filters, the in-app changelog route, and spreadsheet-safe CSV audit export. CI installs Chromium with its system dependencies.

## Integration boundary

- The overview, hash-analysis, audit analytics, Audit Jobs, Python live-session bridge, Python benchmark workspace, Audit History, Mutation, and Wordlist workspaces use the shared backend adapter. The Python single-target session now exposes bounded brute-force charset/length controls, candidate-budget estimates and auto-fit, worker limits, and optional mutation rules; the remaining Flask workflows and full backend-selection parity are still being migrated.
- No live job counts or audit records are fabricated; the page clearly indicates that a backend is not configured.
- The shared backend adapter remains the contract boundary for Python and Rust APIs. Python and Rust resolve the saved-wordlist library under the same per-user application-data directory; an existing checkout-level legacy audit database does not relocate that library.
- Hash identification, digest calculation, bounded Mutation expansion, capability-gated Audit Jobs, filtered Audit History whose algorithm options come from the backend capability catalog, clearly labeled all-time summary totals, safe CSV/JSON export, 7/30/90-day audit analytics, an Astro changelog page backed by the canonical repository CHANGELOG.md, and persistent server-side Wordlist management are integrated.
- The packaged Python application and Windows/Linux portable builds now serve the Astro dashboard from Flask. The legacy Flask-rendered page remains a source-checkout fallback only when no Astro build has been staged. This completes frontend delivery/runtime integration, not every legacy workflow or full Rust/Python feature parity.


## Backend connection

The dashboard uses the same adapter source as the existing Flask dashboard. The CI suite checks that the public frontend copy remains byte-for-byte identical to `hashcrypt/static/backend-adapter.js`.

- By default, API requests use the same origin as the frontend.
- During local development, Astro proxies `/api/*` to the Rust service at `127.0.0.1:5001`.
- To point the built frontend at another v1 API origin, set `PUBLIC_HASHCRYPT_API_URL` at build time (for example, `https://127.0.0.1:5001`).
- The overview reads `GET /api/v1/formats` and `GET /api/v1/jobs`; Audit analytics reads `GET /api/v1/reports?days=7|30|90` from either backend. Hash analysis uses `POST /api/v1/identify` and `POST /api/v1/hash`. Mutation expansion uses the shared `POST /api/v1/mutate` endpoint with server-enforced word, candidate, and output limits. Current Python Live Session uses the same Jobs API: `GET /api/v1/jobs`, `GET /api/v1/jobs/:id`, `POST /api/v1/jobs/:id/{pause,resume,cancel}`, and the ID-bound checkpoint inspect/discard routes. Python creates work from saved wordlist IDs or a bounded charset; it does not submit inline candidate arrays. Python still runs one worker per process, while Rust supports multiple async jobs. Older Python servers that advertise list-only Jobs capabilities use the compatibility `/api/v1/session*` and legacy same-origin control routes. Audit History uses `GET /api/v1/history` on both backends. Filtered JSON export uses `GET /api/v1/history/export` and is capped at 1,000 rows. Both backends expose short-lived in-memory unlock sessions through `POST /api/v1/history/unlock` and `POST /api/v1/history/lock`; plaintext requires a valid token and explicit `include_plaintext=true`. Both expose `POST /api/v1/history/clear`; it rejects active jobs and returns deleted audit/statistics counts.
- Do not put bearer tokens in `PUBLIC_*` environment variables or static build output. Authenticated deployment needs a server-side session/proxy design before enabling credentials.


## Benchmark workspace

The Astro dashboard exposes bounded synthetic benchmarks through Python's same-origin `POST /benchmark` route and Rust's versioned `POST /api/v1/benchmark` route. Select 1–8 raw digest algorithms and a duration of 0.05–2 seconds per algorithm. Results show candidate count, elapsed time, and measured throughput; they are never written to audit history. Rust benchmarks run in a blocking worker outside the async runtime and reject salted, adaptive, and encoded formats.

## Audit Jobs workflow

The Rust Audit Jobs workspace supports multiple asynchronous jobs, per-job detail, pause/resume/cancel, durable checkpoint inspection/discard, and snapshot-based resume with the exact original ordered candidate list. The Python backend exposes the same versioned Jobs route family for a deliberately single-worker lifecycle: Create, Read, Read Detail, Pause, Resume, Cancel, Checkpoint, and Discard Checkpoint are ID-bound and advertised through its capability flags. Python creation consumes opaque saved wordlist IDs or a bounded brute-force charset, never inline candidate arrays or filesystem paths. Python checkpoints stay server-side and are resumed through the matching job ID; candidate lists and recovered plaintext are not sent back to the browser. The dedicated Python Live Session panel renders those operations, safe progress/speed/ETA metrics, and validated checkpoint metadata. Completed records remain in Audit History. Older Python servers that advertise list-only Jobs capabilities continue to work through a narrow legacy Session API compatibility bridge. |


## Audit History

The new history view supports algorithm, result, hash-text, date-range, and row-count filters. It displays session metadata and normalized aggregate statistics from both backends. Plaintext is hidden by default; an explicit passphrase unlock creates a short-lived in-memory session, and a separate reveal checkbox requests plaintext for display and JSON export. The Lock action revokes the session. Encrypted payloads and local paths are never returned. Clear history requires an explicit confirmation, is disabled while jobs are active or history is unlocked, and clears audit rows plus cached wordlist statistics without deleting saved wordlist files.


## Wordlist library

The new frontend can import a local UTF-8 text wordlist (10 MiB / 250,000 entries / 4 KiB per entry), ignore blank/comment lines, preview entries, and populate the Audit Job candidate form. An explicit **Save to server library** action stores it in the configured backend application-data directory. Saved lists can be listed, loaded into the audit form, and deleted by opaque ID. The Rust and Python v1 APIs share the same contract and storage-directory convention; local imports remain in browser memory until saved or submitted with an audit job.


## Mutation workspace

The Astro Mutation workspace calls the shared Python/Rust `POST /api/v1/mutate` endpoint. It accepts up to 10,000 input words (256 UTF-8 bytes per word and 1 MiB total), applies the selected deterministic rules, and enforces a maximum of 50,000 unique candidates and an 8 MiB response limit. The result preview is bounded in the browser; the operator can explicitly transfer the complete returned candidate list into the Rust Audit Job form. This workspace expands candidates only—it does not start a search until the operator submits an audit job.

## Appearance

The Astro dashboard supports dark and light themes. Dark is the default; the selected theme is stored under the shared `hashcrypt-theme` local-storage key and restored in the document head before React hydration. If browser storage is unavailable, the dashboard safely falls back to dark and the in-page toggle continues to work for the current session. The theme toggle exposes an accessible action label and pressed state.
