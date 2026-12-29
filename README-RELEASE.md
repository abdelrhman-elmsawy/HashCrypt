# HashCrypt 2.6.1 — Portable Builds

HashCrypt 2.6.1 is a security, runtime-hardening, and reliability maintenance release for Windows x64 and Linux x86_64. It switches the portable dashboard runtime to Waitress, replaces the unmaintained Rust `chrono` crate (`RUSTSEC-2026-0543`), hardens Windows launchers, checkpoints, and both Python and Rust APIs, and improves mobile layout and keyboard accessibility in the Astro dashboard. Python remains the default feature-complete backend; Rust remains experimental and loopback-only.

## Windows x64

Double-click Start-HashCrypt.bat. It starts the local dashboard in a separate server window, waits until the service is ready, and opens your browser at http://127.0.0.1:5000.

Manual PowerShell alternative:

```powershell
.\hashcrypt.exe --version
.\hashcrypt.exe --help
.\hashcrypt.exe web
```

## Linux x86_64

```bash
chmod +x ./hashcrypt
./hashcrypt --version
./hashcrypt --help
./hashcrypt web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop the dashboard. The Linux binary is built on Ubuntu 22.04 and targets x86_64 systems with a compatible glibc.

## What's updated in 2.6.1

- Bundled Waitress in the Windows and Linux portable executables so `hashcrypt web` serves with a production WSGI server by default, hardened `Start-HashCrypt.bat` with UTF-8 console encoding and safe `cmd /k` invocation, and stabilized `setup.ps1` and `serve.ps1` on Windows PowerShell 5.1.
- Replaced the unmaintained `chrono` crate in the experimental Rust backend with a zero-dependency UTC time helper (`rust/src/utc_time.rs`), resolving `RUSTSEC-2026-0543` (`0` `cargo audit`, `pip-audit`, `npm audit`, and CodeQL alerts).
- Hardened Python CLI, cracker, and Flask API behavior: UTF-8 BOM stripping for wordlists/hashlists, adaptive hash case preservation and cost bounds, `run_benchmark(None)` and resume-offset fixes, plaintext redaction in `hashcrypt stats`, trusted-root and Windows 8.3 alias checkpoint validation, `Cache-Control: no-store`, and brute-force-only `POST /api/v1/jobs` execution.
- Hardened the experimental Rust engine and Axum API: fixed `krb5tgs`/`krb5asrep` panics, wrapped job lifecycle responses in v1 envelopes, cached checkpoint candidate fingerprints, tightened `Host`/`Origin` parsing and per-route body limits, and added `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- Polished the Astro dashboard and public website: zero horizontal overflow at `375x812`, immediate `Escape` dismissal on `InlineConfirm`, live Python session state sync with Overview and Audit History's Clear button, Rust `v2` checkpoint support, and updated CSV+JSON export labels.

## Previous 2.6.0 security and dependency release

- Pinned all GitHub Actions workflows to immutable commit SHAs, added GitHub build-provenance attestations (`actions/attest-build-provenance`), required same-commit green CI before release publication, added an advisory Python & Rust dependency audit job, and enabled Dependabot monitoring for Cargo.
- Upgraded the Rust dependency stack (RustCrypto crates, `axum 0.8`, `rusqlite 0.44`, `base64 0.23`, `rpassword 8.0`, and `rand 0.10` with `SysRng`), resolved all CodeQL findings (0 open alerts), and cleared all `cargo clippy --all-targets -- -D warnings` diagnostics.
- Upgraded Astro (`7.5.3`), `@astrojs/react`, `lucide-react`, `@playwright/test`, and resolved `npm audit` findings via a `domutils` override.
- Replaced native `window.confirm()` calls across the dashboard with an accessible `InlineConfirm` (`role="alertdialog"`) component, fixed light-mode footer contrast, and removed duplicate sidebar icons.
- Stabilized parallel Rust server tests and live browser history-refresh polling.

## Previous 2.5.9 maintenance

- Made repeated cancellation requests for the same Python job idempotent during cancellation and after the job reaches `cancelled`.
- Kept HTTP 409 for other unsupported state transitions and HTTP 404 for unknown job IDs.
- Hardened the live Hashlist checkpoint-discard workflow to synchronize on the newly started job ID and verify checkpoint ownership before discard.
- Updated the API contract, Python Jobs API documentation, and live backend regression tests.
- Built Windows/Linux portable archives and verified the extracted packages on clean runners as part of the release workflow.

## Previous 2.5.8 frontend maintenance

- Updated the Astro frontend from 7.5.0 to 7.5.2, including its compatible internal dependency set.
- Updated Lucide React from 1.89.0 to 1.94.0.
- Reconciled the frontend lockfile with both dependency updates and retained the explicit css-what override in package.json and package-lock.json.
- Kept the Python package and experimental Rust crate versioning independent from the Astro frontend package version.

## Previous 2.5.6 dashboard clarity

- Renamed the Overview panel to **Job API capabilities** and clarified that its status describes only the selected backend's versioned Jobs API.
- Replaced ambiguous `Not supported` labels with `Not exposed by this API` for operations not exposed by that endpoint.
- Clarified that Python Live Session controls and Rust Audit Jobs are separate backend workflows.
- Added desktop/mobile browser regression coverage for Rust capabilities and Python's separate live-session workflow.

## Previous 2.5.5 reliability improvements

- Serialized checkpoint reads, writes, and deletion within the running Python process to prevent in-process read/write races.
- Added bounded exponential retry for transient Windows `PermissionError` sharing violations during atomic checkpoint replacement.
- Preserved the last good checkpoint when replacement ultimately fails and ensured temporary files are cleaned up.
- Added regression coverage for transient Windows file locks and verified the Python checkpoint suite across Python 3.9–3.13.

## Previous 2.5.4 improvements

- Completed behavior-level Astro migration verification for all 30 in-scope dashboard workflows: 30 Verified, 0 Partial, and 1 CLI workflow requiring no UI migration. This is workflow parity, not a claim of pixel-identical screens or identical Python/Rust engine capabilities.
- Added a dedicated Astro hashlist import flow with UTF-8, structure, duplicate, file-size, target-count, and candidate-limit validation before saved inputs are passed to the selected backend.
- Improved cross-workspace wordlist save, refresh, replacement, deletion, and selected-ID synchronization across Python sessions and Rust Audit Jobs.
- Expanded real Python session and Rust asynchronous-job coverage for lifecycle controls, salted/adaptive workflows, mixed-format hashlists, backend capability gates, and bounded validation. Unsupported combinations remain explicitly rejected rather than silently advertised.
- Added cross-backend History pagination and filter coverage, improved empty CSV/JSON export behavior, and hardened History clearing against concurrent job starts. Storage failures return sanitized API errors.
- Strengthened checkpoint persistence and recovery across process restarts, including resume validation, concurrent snapshot semantics, safe discard behavior, and preservation of separate Audit History records.
- Expanded structural hash-identification coverage and clarified backend-specific identification boundaries: Python supports its declared structural signatures; Rust identification remains raw-hex-only.

## Included features

- Bounded candidate verification for the supported Python and Rust format sets, including the documented encoded and capture formats, subject to each backend's explicit capability and per-format candidate limits.
- Mixed-algorithm raw hashlist workflows; Python additionally supports its documented single-format salted hashlist path, while Rust supports its advertised bounded salted/adaptive/encoded hashlist workflows.
- Dictionary and brute-force candidate searches, eight explicit salted fast-hash formats, mutation rules, cancellation, pause/resume where advertised, and safe same-backend checkpoint recovery.
- Astro + React dashboard workspaces for hash analysis, Python sessions, Rust jobs, wordlists, hashlist import, mutation, audit history, analytics, benchmarks, and changelog.
- Cross-backend audit history, bounded pagination and export, filtered reports, and explicit opt-in encrypted-plaintext unlock/reveal; recovered plaintext remains redacted by default.
- CLI compatibility and portable Windows/Linux command-line builds.

## Data, privacy and compatibility

Python remains the default, feature-complete application. Rust remains experimental and loopback-only; do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping. Backend capabilities and checkpoint formats remain distinct. Resume is same-backend only; no cross-backend checkpoint conversion is supported. Recovered plaintext is not saved by default.

Legacy formats such as Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 retain historical algorithms solely to verify existing records. These compatibility paths must not be used to create new credentials or encrypt new application data.

These are portable console applications, not native desktop GUI installers. The Windows executable is not code-signed. The release targets Windows x64 and Linux x86_64 only.

To upgrade, stop the running dashboard and replace the extracted application files. Keep the per-user data directory unchanged. To remove the application, delete the extracted folder; audit data and uploaded wordlists remain in the per-user data directory. Verify archives with SHA256SUMS.txt.
