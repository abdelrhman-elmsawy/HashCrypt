# HashCrypt 2.5.7 — Portable Builds

HashCrypt 2.5.7 is a stable feature and reliability release for Windows x64 and Linux x86_64. It completes the versioned Python Jobs API lifecycle and connects the Astro Python Live Session controls to that API. Python remains a single-worker-per-process backend; Rust remains a separate experimental multi-job backend and loopback-only.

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

## What's updated in 2.5.7

- Added Python Jobs API create, list, per-job detail, pause, resume, cancel, checkpoint inspection, and checkpoint discard through stable opaque job IDs.
- Bound Python lifecycle and checkpoint operations to the matching job ID, including atomic ID checks during pause, resume, and cancel.
- Kept Python checkpoint data server-owned. Job snapshots exclude hashes, salts, candidate contents, local paths, mutation rules, and recovered plaintext; a valid checkpoint can be resumed after process restart using its original job ID.
- Connected Astro Python Live Session to the Jobs API, retained a compatibility bridge for older list-only Python servers, and separated fast status polling from checkpoint validation.
- Made invalid checkpoint validation errors visible in the dashboard and added a safe discard action for an inactive job's unavailable checkpoint.
- Added backend, adapter, desktop/mobile browser, and live Python/Rust integration tests for lifecycle actions, stale IDs, checkpoint safety, and recovery.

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
