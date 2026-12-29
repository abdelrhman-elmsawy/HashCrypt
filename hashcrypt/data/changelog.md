# Changelog

All notable HashCrypt changes are documented here.

## Unreleased

## 2.6.1 — 2026-12-29

### Security & Dependencies
- Replaced the unmaintained `chrono` crate in `rust/` with a zero-dependency UTC timestamp module (`rust/src/utc_time.rs`), resolving `RUSTSEC-2026-0543` (`0` advisories across `cargo audit`, `pip-audit`, `npm audit`, and CodeQL).
- Hardened `Start-HashCrypt.bat` against `%~dp0` shell interpolation inside `cmd /k`, enabled UTF-8 console output (`chcp 65001`, `PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`), and added `-UseBasicParsing` to launcher health probes.
- Tightened Flask checkpoint validation to require trusted wordlist roots while supporting Windows 8.3/alias path spellings, added `Cache-Control: no-store` to `/status` and `/history`, excluded internal paths from `/status`, stopped legacy endpoints from auto-decrypting via `HASHCRYPT_ENCRYPTION_PASSPHRASE`, and switched unlock session caps to LRU eviction.
- Tightened Rust Axum `Host`/`Origin` parsing (rejecting malformed IPv6/userinfo/zero-port hosts), tightened router-wide `DefaultBodyLimit` with explicit per-route limits, added `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, used constant-time token comparison for unlock lookup/revoke, and sanitized internal error messages.

### Python Core, CLI & Packaging
- Enabled Waitress production WSGI serving in `hashcrypt web` and bundled Waitress in Windows/Linux PyInstaller release builds (`--collect-all waitress`).
- Stripped leading UTF-8 BOM (`utf-8-sig`) across wordlist and hashlist loaders, fixed `run_benchmark(None)` default raw-digest selection, fixed end-of-wordlist resume zero-step `ValueError`, preserved case and added structural/cost validation for adaptive hashes (`bcrypt`, `sha512crypt`), and restored unreachable `NTLM hash pair` identification.
- Redacted stored plaintext in `hashcrypt stats`, fixed `HH:MM:SS` elapsed formatting and `--no-color`, enforced adaptive candidate caps after mutation/brute-force expansion, enabled SQLite `WAL` + `busy_timeout`, batched hashlist DB logging, fixed FD double-close and upload/benchmark locking in `webapp.py`, and fixed brute-force-only job starts via `POST /api/v1/jobs`.
- Eliminated setuptools PEP 420 packaging warnings in `pyproject.toml` and `MANIFEST.in`, and hardened `setup.ps1` and `serve.ps1` for Windows PowerShell 5.1.

### Rust Backend
- Fixed `expected_hex_len()` panics on `krb5tgs`/`krb5asrep`, stripped UTF-8 BOM in Rust wordlist/hashlist readers, persisted `salt_used` for async jobs, and added `plaintext_encrypted` schema migration in `db::open()`.
- Wrapped `GET/POST /api/v1/jobs/{id}` lifecycle responses in versioned v1 envelopes, cached streaming SHA-256 checkpoint candidate fingerprints (eliminating `O(N^2)` rehashing), throttled checkpoints to 2 seconds, added Python saved-wordlist layout compatibility, and completed format catalog labels/families.

### Dashboard, Accessibility & Website
- Eliminated mobile (`375x812`) horizontal overflow across dashboard panels and analytics containers, auto-focused Cancel in `InlineConfirm` so `Escape` dismisses immediately with focus restoration, and added keyboard-focusable table scroll regions and `<th scope="col">` headers.
- Synchronized Python Live Session active-to-terminal state transitions with `DashboardShell` Overview counts and Audit History's `Clear history` button, added Rust `v2` checkpoint support to `backend-adapter.js`, and clarified CSV+JSON export labels.
- Updated `docs/site/` (`index.html`, `docs.html`, `sitemap.xml`) and release docs to `v2.6.1`, resolving docs sidebar/layout and CodeQL findings in `frontend/tests/site.spec.ts`.

## 2.6.0 — 2026-12-28

### Security & Supply Chain
- Pinned all GitHub Actions workflows to immutable commit SHAs and added GitHub build-provenance attestations (`actions/attest-build-provenance`) to release artifacts.
- Required same-commit green CI verification before release publication, added an advisory Python & Rust dependency audit job, and masked ephemeral randomly generated test passphrases in CI.
- Extended `packaging/check_release_metadata.py` to enforce `SECURITY.md` version synchronization and enabled Dependabot monitoring for Cargo.
- Eliminated zero-initialized WPA PMK buffers in `rust/src/encoded.rs` using `pbkdf2::pbkdf2_hmac_array`, bringing open CodeQL Code Scanning alerts to `0`.

### Rust Backend
- Upgraded Rust dependencies across RustCrypto crates, `axum 0.8`, `rusqlite 0.44`, `base64 0.23`, `rpassword 8.0`, and migrated `rand` from `0.8` to `0.10` (`SysRng`, `TryRng`, `RngExt`, `SampleString`).
- Resolved all Rust compiler warnings on Windows and all `cargo clippy --all-targets -- -D warnings` diagnostics across `lib`, `bin`, and test targets.

### Dashboard & Frontend
- Replaced all browser `window.confirm()` calls (`AuditHistory.jsx`, `AuditJobs.jsx`, `PythonSession.jsx`, `Wordlists.jsx`) with an accessible `InlineConfirm.jsx` (`role="alertdialog"`) component and updated desktop/mobile/live Playwright tests.
- Fixed light-mode footer contrast, removed duplicate sidebar icons, upgraded Astro (`7.5.3`), `@astrojs/react` (`7.1.11`), `lucide-react` (`1.96.0`), and `@playwright/test` (`1.66.1`), and resolved `npm audit` highs via a `domutils` override.
- Updated the GitHub Pages website (`docs/site/index.html`, `docs/site/docs.html`) to `v2.6.0` and documented build-provenance attestations.

### Testing & Reliability
- Stabilized parallel Rust server tests (`lock_env`, `lock_idle_job_lifecycle`, concurrent audit-row assertions, and debug bcrypt completion deadlines) so all 128 Rust tests pass in parallel.
- Updated `verifyEncryptedHistory` in `frontend/tests/live/live-backend.spec.ts` to poll `Refresh history` until asynchronous Rust SQLite audit rows commit, and read `HASHCRYPT_ENCRYPTION_PASSPHRASE` from the environment.

## 2.5.9 — 2026-12-21

### Python Jobs API
- Made repeated cancellation requests for the same Python job idempotent while cancellation is in progress and after the job reaches `cancelled`, returning the current job snapshot.
- Clarified the distinction between idempotent cancellation and other unsupported state transitions in the API contract and Python Jobs API documentation.

### Checkpoint reliability
- Hardened the live Hashlist checkpoint-discard browser workflow so it synchronizes with the newly started job ID and verifies that the checkpoint belongs to that job before discard.
- Aligned live backend regression coverage with the documented cancellation behavior and guarded against stale polling state.

## 2.5.8 — 2026-12-21

### Frontend dependencies
- Updated Astro from 7.5.0 to 7.5.2 and Lucide React from 1.89.0 to 1.94.0.
- Reconciled the frontend lockfile with the updated dependency tree.
- Preserved the explicit `css-what` override in both `frontend/package.json` and `frontend/package-lock.json`.

### Release validation
- Re-ran CI, Python compatibility tests, Rust formatting/Clippy/crate tests on Windows and Ubuntu, Astro desktop/mobile browser tests, live Python/Rust integration, and Python source/wheel distribution checks.
- Built Windows x64 and Linux x86_64 portable archives and verified both extracted archives on clean runners.
- The release workflow generates SHA-256 checksums and build provenance before publication.

## 2.5.7 — 2026-12-15

### Python Jobs API
- Exposed Python single-worker create, list, per-job detail, pause, resume, cancel, checkpoint inspect, and checkpoint discard through the versioned Jobs API with stable opaque job IDs.
- Bound every Python control and checkpoint operation to the requested job ID; kept checkpoint inputs server-owned, excluded candidate lists and recovered plaintext from API snapshots, and preserved the one-worker-per-process execution model.
- Routed the Astro Python Live Session through the Jobs API and separated lightweight status polling from checkpoint validation; older list-only Python APIs retain a compatibility bridge to the previous session endpoints.
- Displayed checkpoint validation failures in the Python Live Session panel and added an explicit discard action for unavailable checkpoints when their job is inactive.
- Added Python backend, adapter, desktop/mobile browser, and live Python/Rust integration coverage for all eight lifecycle operations, stale/unknown IDs, active checkpoint guards, and recovery after invalid checkpoint metadata.

## 2.5.6 — 2026-12-15

### Dashboard clarity
- Renamed the Overview integration panel to **Job API capabilities** so its scope is explicit.
- Changed unavailable operation labels from `Not supported` to `Not exposed by this API`, distinguishing an endpoint boundary from an application-wide feature limitation.
- Added backend-specific guidance: Python's versioned Jobs API is read-only while Python Live Session controls remain available separately; Rust lifecycle capabilities are exposed through its versioned Jobs API and managed in Audit Jobs.
- Added browser regression coverage for both Rust capability reporting and Python's separate live-session controls. No hash engine, job lifecycle, or authorization behavior was changed by this UI clarification.

### Verification
- Python self-tests: 841 passed / 0 failed on each supported version, Python 3.9–3.13.
- Rust crate tests: 84 passed / 0 failed on Ubuntu and 83 passed / 0 failed on Windows.
- Astro Chromium desktop/mobile suite: 160 passed.
- Live Python/Rust browser integration: 43 passed.
- CodeQL passed for Python, Rust, JavaScript/TypeScript, and GitHub Actions.
- Windows/Linux portable builds and clean-runner verification passed.
- Release distributions and release metadata validation passed.

## 2.5.5 — 2026-12-15

### Fixed and reliability
- Serialized Python dashboard checkpoint reads, writes, and deletion within the running process to prevent in-process read/write races.
- Added bounded exponential retry for transient Windows file-sharing violations during atomic checkpoint replacement.
- Preserved the last valid checkpoint if all replacement attempts fail and removed incomplete temporary files.
- Kept checkpoint payload size/schema validation and recovered-plaintext exclusion unchanged.

### Verification
- Python self-tests: 841 passed / 0 failed on each supported version, Python 3.9–3.13.
- Rust crate tests: 84 passed / 0 failed on Ubuntu and 83 passed / 0 failed on Windows.
- Astro Chromium desktop/mobile suite: 158 passed.
- Live Python/Rust browser integration: 43 passed, including Rust process-restart checkpoint recovery.
- CodeQL passed for Python, Rust, JavaScript/TypeScript, and GitHub Actions.
- Windows/Linux portable builds and clean-runner verification passed.

## 2.5.4 — 2026-12-15

### Dashboard and API
- Completed behavior-level Astro migration verification for all 30 in-scope operational dashboard workflows: **30 Verified / 0 Partial / 1 no-migration-required**. This does not claim pixel-identical rendering or identical Python/Rust capabilities.
- Added a dedicated Astro hashlist import flow with duplicate-aware preview, UTF-8 and structure validation, saved-input handoff, and backend-authoritative target and candidate limits.
- Improved shared wordlist save, refresh, replacement, deletion, and selected-ID synchronization across Python sessions and Rust Audit Jobs, including stale-response and failed-refresh handling.
- Expanded live Python session and Rust asynchronous-job coverage for lifecycle controls, salted/adaptive searches, mixed hashlists, capability gates, malformed inputs, and resource boundaries.
- Improved structured hash identification in Python and made backend-specific identification capabilities explicit; Rust remains raw-hex-only for identification.

### Audit history and recovery
- Added cross-backend History pagination and deeper filter coverage while retaining the bounded latest-1,000-row CSV/JSON export contract.
- Hardened History clearing against concurrent audit-job starts and duplicate lifecycle requests; Python and Rust storage/query failures return sanitized API responses.
- Strengthened Python and Rust checkpoint validation, durability, process-restart resume, concurrent snapshot semantics, and discard safety. Rust checkpoint discard remains idempotent and does not delete its separate Audit History record.
- Improved empty CSV/JSON exports, stale History response handling, and unlock/lock and redaction regression coverage.

### Verification and maintenance
- Expanded live Python Flask and Rust Axum integration tests for raw and salted formats, mixed hashlists, adaptive candidate caps, malformed-target handling, lifecycle transitions, History filters/exports, and checkpoint recovery.
- Expanded Astro desktop/tablet/mobile browser coverage for navigation, accessibility, workspace validation, backend retry and failure states.
- Extended portable smoke verification for packaged-dashboard availability, user-data continuity, and Python checkpoint recovery after process restart.
- Kept release metadata validation aligned across the Python package, Python module, README, portable release guide, release notes, and CHANGELOG; Rust and frontend versions remain independently versioned.

## 2.5.3 — 2026-12-10

### Security and reliability
- Added explicit CodeQL suppression annotations at the exact legacy algorithm call sites, documenting the compatibility requirements for existing records.
- Kept DES/ECB restricted to offline verification of existing NetNTLMv1 challenge-response records; no new encryption or credential-storage use was introduced.
- Kept Drupal 7 iterative SHA-512 and Joomla salted-MD5 procedures solely for verification of existing legacy records.
- Retained the 2.5.2 hardening for Rust checkpoint validation, benchmark allocation, and Astro static asset path protections.

### Verification and distribution
- Published official stable portable builds for Windows x64 and Linux x86_64.
- CI, portable build and clean-runner verification, and CodeQL analysis passed for the release source commit.
- Release assets include platform archives, SHA-256 checksums, and build provenance.

## 2.5.2 — 2026-12-10

### Security
- Hardened Astro asset serving against path traversal and added a regression test with a real outside-root file.
- Added strict checkpoint metadata and candidate-list bounds; hashlist checkpoint validation and resume now reuse one parsed DTO.
- Removed request-sized preallocation from the Rust benchmark endpoint.

### Tests and compatibility
- Moved Rust known-answer protocol data into fixtures.
- Removed test-only DES response generation and replaced Joomla MD5 and NetNTLMv2 HMAC-MD5 test generation with precomputed vectors.
- Retained legacy verification algorithms only for compatibility with existing Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 records.

### Verification
- CI passed across Python 3.9–3.13, Windows compatibility, Rust on Windows and Ubuntu, Astro browser tests, and distribution builds.
- Portable Windows/Linux builds and clean-runner smoke verification passed.
- CodeQL analysis completed for Python, JavaScript/TypeScript, Rust, and GitHub Actions.


## 2.5.1 — 2026-12-10

### Fixed
- Corrected the Rust v1 hashlist-job creation handler return type to match its versioned response envelope, restoring Rust compilation on Windows and Ubuntu.
- Updated Astro desktop/mobile job-creation fixtures to return the same versioned envelope as the Rust API.

### Improved
- Rust POST /api/v1/jobs and POST /api/v1/jobs/hashlist now include api_version 1 and backend rust in their responses.
- Both frontend backend-adapter copies validate the version/backend identity before accepting created jobs.
- Added adapter rejection tests for wrong API versions and backend identities.

### Verification
- CI 48449113154: 11/11 jobs passed.
- Portable 48449113076: 4/4 Windows/Linux build and clean-runner jobs passed.
- CodeQL 48449112829: 4/4 analysis jobs passed.


## 2.5.0 — 2026-12-10

### Release highlights
- Completed bounded Python and Rust candidate verification for all 18 formats in the reference table.
- Expanded Rust salted/adaptive hashlist and brute-force support, asynchronous mutation expansion, and same-backend checkpoint recovery.
- Completed the major Astro dashboard UI migration with workspaces for Python sessions, Rust jobs, wordlists, mutation, history, analytics, and benchmarks.
- Aligned Python/Rust audit-history unlock and encrypted-plaintext interoperability while retaining explicit reveal and redacted defaults.
- Strengthened packaged data-continuity checks and versioned Rust checkpoint API contracts.

## 2.5.0 — 2026-12-10

### Website and documentation
- Added keyboard-accessible mobile navigation and canonical URL metadata to the public website.
- Kept GitHub Releases download links usable when the release API lookup is unavailable.
- Synchronized the launch roadmap, security support policy, and Python/Rust parity documentation with the published v2.4.0 release and verified CI evidence.

### Added
- Added capability-driven Audit History algorithm filters in Astro and aligned Rust history/export filter normalization with Python for algorithm aliases, status casing, whitespace, and date handling.
- Clarified that Audit History summary cards show all-time totals independent of table/export filters, and made mobile navigation tests wait for explicit React hydration readiness to eliminate a click-before-hydration race.
- Added bounded Python and Rust candidate verification for Kerberos 5 TGS-REP and AS-REP etype-23 captures, including strict input bounds, RC4-HMAC checks, and 128-candidate search ceilings.
- Added bounded Rust `/api/v1/benchmark` support and enabled the Astro benchmark workspace for raw digest algorithms on both Python and Rust without audit-history persistence.
- Added shared versioned audit reports for Python and Rust, including all-time algorithm comparisons and gap-filled 7/30/90-day UTC activity trends.
- Added an Astro Audit Analytics workspace with selectable reporting periods, summary metrics, daily activity visualization, and accessible data tables.
- Added a safe Python live-session API and Astro workspace for progress, speed, ETA, validated checkpoint metadata, pause/resume/stop, and restart checkpoint recovery through the existing same-origin Flask controls.
- Added an Astro changelog route backed by the canonical repository `CHANGELOG.md` and linked it from the new dashboard navigation.
- Added filtered CSV export to the Astro Audit History view with spreadsheet-formula injection mitigation; recovered plaintext is included only when explicitly revealed in an unlocked session.
- Rust asynchronous job creation now supports bounded mutation expansion before worker execution and checkpoint fingerprinting.
- Added matching Python/Rust versioned history unlock and lock endpoints with 15-minute in-memory sessions, explicit plaintext opt-in, redacted defaults, and no-store responses; the frontend now provides unlock, reveal, export, and lock controls.
- The shared frontend adapter now normalizes per-format candidate ceilings and keeps history unlock tokens in memory only.
- Experimental native Rust crate with digest generation, bounded dictionary and brute-force searches, mixed-format hashlists, filtered CSV/JSON history export, a Clap CLI, a loopback-only Axum API, shared SQLite audit history, and verified Python-compatible HCPT v1 AES-256-GCM interoperability; broader engine feature parity remains incomplete.
- Added bounded Python single-target candidate verification for MD5-crypt, SHA-256-crypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA1/SHA256, Django SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2, NetNTLMv1/NetNTLMv2, and WPA PMKID (22000); encoded/capture formats retain a 128-candidate ceiling and explicit work-factor/input limits. WPA EAPOL remains identify-only.
- CLI audit-history export to CSV and JSON with algorithm, status, target-substring, and UTC date filters; recovered plaintext is excluded by default and CSV text is protected against spreadsheet-formula execution.
- Transactional clear-all audit history in SQLite, including cached wordlist metadata, exposed through a protected Dashboard action that refuses to run during an active job.
- Server-authoritative `GET /api/formats` catalog used by Dashboard algorithm selectors, with format families and hashlist capability metadata.
- Configurable candidate budgets in CLI and Dashboard, defaulting to 1,000,000 planned brute-force candidates with a hard maximum of 10,000,000.
- Packaged `/changelog` Dashboard page so release history is available in installed and portable builds.
- Bounded multipart wordlist and hashlist uploads to private local storage, with UTF-8 validation, file/entry limits, random filenames, and restrictive permissions.
- Dashboard hashlist pause/resume and restart-safe checkpoints. Checkpoints store verified candidate offsets and indexes, not recovered plaintext.
- Cross-platform `setup`, `serve`, and `uninstall` scripts for Python, Rust, or both backends on Linux and Windows; uninstall removes build artifacts only.
- Rust CLI `clear-history` command clears audit sessions and cached wordlist metadata transactionally from the shared SQLite database.

### Improved
- Mixed-algorithm Hashlist parsing with algorithm-qualified lines (algorithm:hash), optional fallback algorithm for legacy bare-hash files, and per-target algorithm metadata in CLI, Dashboard results, and SQLite history.
- Shared candidate-pass accounting across algorithms, including optimized LM full/half-hash lookup.
- Portable-bundle smoke tests read the version from package metadata and verify the dashboard health, CSS, and JavaScript endpoints.
- Light-theme contrast, narrow-screen layouts, accessible table scrolling, and safe Dashboard session-state handling.
- Hashlist upload controls now use the same local-only and same-origin protections as other Dashboard mutations.

### Tests
- Added coverage for CLI exports, clear-history transactions, format-catalog responses, candidate budgets, private uploads, pause/resume, and hashlist checkpoint recovery without plaintext persistence.
- Verify restart-resume rejects changed or untrusted hashlist/wordlist inputs and validates saved matches against the original candidates.
- Playwright coverage for the public website's mobile navigation, keyboard dismissal, and fallback release links.

- Improve light-theme contrast for analytics, reports, security notes, filters, navigation hover states, and copy controls; keep disabled controls legible.
- Stack audit controls and brute-force inputs cleanly on narrow 320–480px viewports, and make benchmark and analytics controls fill the available mobile width.
- Make algorithm-comparison and benchmark tables keyboard-focusable scroll regions, with touch-friendly horizontal scrolling on narrow screens.
- Fetch global audit summary statistics only on initial load and after an audit completes, rather than on every History filter change.
- Ignore stale audit-summary responses so older requests cannot overwrite newer dashboard metrics.
- Pause dashboard status polling while the tab is hidden, then refresh immediately when the dashboard becomes visible again.
- Serialize dashboard audit creation, pause/resume/stop controls, and saved-checkpoint actions to prevent overlapping state changes.
- Ignore stale live-status and checkpoint-availability responses after newer actions, and keep new audits locked while a restored session is active.
- Reconcile rejected audit submissions against the authoritative server state instead of resetting a still-active session.

### Fixed
- Require the Windows launcher health check to identify a HashCrypt response before reusing the default local dashboard port.
- Transition paused dashboard audits to stopping when a stop request is received, keeping the live session state aligned with the stop signal.
- Prevent saved-checkpoint controls from reappearing after an older availability request returns.
- Reject checkpoint deletion while an audit is starting, running, stopping, or paused.

### Tests
- Verify the local dashboard health endpoint returns HTTP 200 with a JSON `status: ok` response.
- Added a backend regression for stopping an audit while it is paused.
- Verify dictionary and brute-force workers exit immediately when cancelled during a paused wait.
- Added light-theme regression checks for analytics/filter contrast, visible disabled controls, refresh-button styling, and keyboard focus.
- Added a dashboard regression check for compact 320–360px and 480px layouts, including action buttons, brute-force inputs, and history filters.
- Added a dashboard regression check for labeled, keyboard-accessible analytics table scroll regions and touch-scrolling support.
- Added dashboard regressions for independent History summary refresh, stale summary responses, visibility-aware polling, stale status/checkpoint responses, active-session control locking, rejected submissions, and checkpoint deletion during active audits.

### Limits
- Mixed mode intentionally excludes externally salted and adaptive bcrypt/sha512crypt/phpass targets; existing single-algorithm salted hashlist support remains available.
- LM mixed-hashlist runs retain the existing 128-candidate cap.

## 2.4.0 — 2026-12-08

### Added
- Experimental Rust backend with a Clap CLI, loopback-only Axum API, bounded digest searches, mixed-format hashlist support, shared SQLite audit writes, and Python-compatible encrypted-audit interoperability.
- Filtered CSV/JSON audit-history export, transactional clear-history, server-authoritative format catalog, and bounded private wordlist/hashlist uploads.
- Dashboard hashlist pause/resume and restart-safe checkpoint recovery with input-signature and candidate-index validation.
- Configurable candidate budgets and cross-platform Python/Rust setup, serve, and uninstall scripts.

### Improved
- Mixed-algorithm hashlist parsing and shared candidate-pass accounting.
- Dashboard responsive layouts, light-theme contrast, safe session-state handling, and serialized job/checkpoint controls.
- Regression coverage for exports, uploads, budgets, checkpoint recovery, and plaintext non-persistence.

### Compatibility notes
- Python remains the default full-featured application. The Rust backend is experimental and has a narrower feature set; consult the README for current parity limits.

## 2.3.0 — 2026-12-06

### Added
- One-pass Hashlist mode in the Dashboard for multiple targets sharing one hash format.
- Eight explicit salted MD5/SHA-1/SHA-256/SHA-512 formats with fixed password+salt or salt+password ordering.
- Optional Passlib-backed bcrypt, sha512crypt and phpass verification, plus LM 16-character half-hash and 32-character full-hash support.
- Dashboard ETA, a bounded Auto-fit action, salt/mutation inputs, and a remembered light/dark theme.
- `Start-HashCrypt.bat` for one-click Windows Dashboard startup; included in the Windows portable archive.

### Security and limits
- Adaptive and LM searches are capped at 128 candidates per run.
- bcrypt cost is capped at 12, sha512crypt rounds at 1,000,000, and phpass cost at 12.
- Dashboard Hashlist and wordlist inputs use the existing server-built trusted-file index.
- Adaptive hashes embed their salts; external salt input is rejected for adaptive/LM formats.
- Rust and GPU backends are not part of this release; the candidate engine remains Python.

### Tests
- Added salted-format test vectors, adaptive verification/work-factor tests, LM half-hash tests, and Dashboard Hashlist/mutation/salted-flow coverage.

## 2.2.2 — 2026-12-06

### Fixed
- Stage portable releases as drafts, upload Windows and Linux archives plus SHA-256 checksums, and publish only after all assets are attached. This avoids attempts to modify a published immutable release.
- Supersede the empty immutable `v2.2.1` release with `v2.2.2`, which carries the complete portable downloads.

## 2.2.1 — 2026-12-06

### Security
- Resolved all 13 CodeQL code-scanning alerts by restricting dashboard wordlist selection to server-indexed trusted files, hiding internal exception details from API responses, and granting CI jobs only the repository read permission they need.
- Added cross-platform path-normalization coverage for trusted wordlists on Windows and Linux.

### Fixed
- Added a protected remote dashboard mode with HTTP Basic Authentication, exact hostname allowlist, HTTPS-only same-origin mutations, and non-cacheable responses.
- Hashlist CLI audit logging now explicitly opens and closes SQLite storage instead of treating AuditDB as a context manager; added an end-to-end persistence regression test.

### Added
- Added Windows x64 and Linux x86_64 one-file release packaging, including automated CLI/dashboard smoke tests and SHA-256 checksums for published release assets.
- Added regression coverage for PBKDF2 work-factor type/range validation and tampered encrypted-audit KDF metadata.
- Optional AES-256-GCM encryption for recovered audit plaintext, using per-record random salt/nonce, PBKDF2-HMAC-SHA256 key derivation, and authenticated binding to the algorithm and target hash.
- CLI passphrase prompts and environment-based dashboard/history unlocking; encrypted entries remain redacted when locked.
- Backward-compatible SQLite migration adding the encrypted-plaintext column without changing existing audit rows.
- Filter-aware JSON export for complete dashboard audit history, alongside the existing CSV export.
- Local dashboard benchmark with bounded per-algorithm runtime, loopback/same-origin protections, and no audit persistence.
- Added SHA-512/224 and SHA-512/256 digest engines, identification candidates, dashboard selection, and test vectors.
- Added a portable RIPEMD-160 digest engine, CLI/dashboard selection, hashlist support, and standardized test vectors.
- Bounded dictionary mutation rules (case variants, leetspeak, numeric and year suffixes) with deduplication and a 250,000-candidate cap.
- Local synthetic per-algorithm benchmark command with bounded duration and no audit persistence.
- Crash-safe dashboard checkpoints with automatic periodic saves and explicit resume/discard controls after a dashboard restart.
- Exact dictionary and brute-force candidate offsets; dashboard brute-force checkpoints use one worker to guarantee contiguous progress.
- Wordlist fingerprint validation prevents resuming a checkpoint against a changed or missing wordlist.
- Checkpoint restart/resume lifecycle tests for dictionary and brute-force dashboard jobs.

## 2.2.0 — 2026-12-06

### Added
- Pre-flight brute-force keyspace estimates with explicit multi-algorithm pass counts and workload warnings.
- All-time audit summary metrics in the local dashboard.
- Audit-history search by partial target hash, algorithm, result, and inclusive UTC date range.
- CSV export for all rows matching the active history filters, with spreadsheet-formula neutralization and non-cacheable responses.
- Per-algorithm audit comparisons covering recovered and failed passes, attempts, average elapsed time, and average hash rate.
- Daily audit activity trends with selectable 7-, 30-, and 90-day UTC periods, including zero-activity dates.

### Improved
- SQLite indexes and range-based timestamp queries for more efficient audit-history filtering and daily reporting.
- Audit-pass aggregation across ambiguous MD5, NTLM, and raw MD4 auto-mode runs.
- Dashboard result summaries and audit-history wording to distinguish individual algorithm passes from a user-requested run.

### Verified
- Self-test suite across Python 3.9, 3.10, 3.11, 3.12, and 3.13.
- Windows compatibility checks on Python 3.9 and 3.13.
- Source and wheel distribution builds, installed-wheel smoke checks, dashboard JavaScript syntax, and CLI smoke tests.

### Security and use
- HashCrypt remains intended for authorized coursework, controlled labs, and security assessments.
- The unauthenticated web dashboard is restricted to loopback access; it is not a public-facing service.
- Recovered plaintext remains excluded from audit storage unless the operator explicitly opts in.
- The project remains classified as Beta; this release does not claim production certification.
