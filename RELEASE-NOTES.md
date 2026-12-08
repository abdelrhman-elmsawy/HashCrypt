# HashCrypt 2.4.0

HashCrypt 2.4.0 is a feature release for Windows x64 and Linux x86_64. It advances the Python application and introduces an experimental native Rust backend while keeping Python as the default full-featured application.

## Downloads

- **Windows x64:** `hashcrypt-2.4.0-windows-x64.zip` — portable `hashcrypt.exe`, `Start-HashCrypt.bat`, local dashboard, demo wordlist, README, and license.
- **Linux x86_64:** `hashcrypt-2.4.0-linux-x86_64.tar.gz` — portable `hashcrypt` executable, local dashboard, demo wordlist, README, and license.
- **SHA-256:** `SHA256SUMS.txt` verifies both archives.
- **Build provenance:** `BUILD-PROVENANCE.txt` records the source commit, package version, and GitHub Actions workflow run used to produce the release assets.

## New features

- Experimental native Rust crate with digest generation, hash identification, bounded dictionary and brute-force searches for supported digest formats, mixed-format hashlists, a Clap CLI, and a loopback-only Axum API.
- Shared SQLite audit writes and Python-compatible HCPT v1 AES-256-GCM encrypted-audit interoperability between Python and Rust.
- Rust CLI filtered CSV/JSON history export and transactional `clear-history` command.
- Python CLI audit-history export to CSV and JSON with algorithm, status, target-substring, and UTC date filters; recovered plaintext is excluded by default and CSV formula execution is mitigated.
- Transactional clear-all audit history in SQLite, including cached wordlist metadata, exposed through a protected Dashboard action.
- Server-authoritative `GET /api/formats` catalog with format families and hashlist capability metadata.
- Bounded multipart wordlist and hashlist uploads to private local storage, with UTF-8 validation, file/entry limits, random filenames, and restrictive permissions.
- Dashboard hashlist pause/resume and restart-safe checkpoints. Checkpoints retain verified candidate offsets and indexes, not recovered plaintext.
- Configurable candidate budgets in CLI and Dashboard, defaulting to 1,000,000 planned brute-force candidates with a hard maximum of 10,000,000.
- Cross-platform setup, launch, and uninstall scripts for Python, Rust, or both backends.

## Improvements and security

- Improved mixed-algorithm hashlist parsing with algorithm-qualified lines, optional fallback algorithm for legacy bare-hash files, and per-target algorithm metadata.
- Shared candidate-pass accounting across algorithms, including optimized LM full/half-hash lookup.
- Stronger checkpoint restore validation rejects changed or untrusted inputs and verifies saved matches against original candidates.
- Improved light-theme contrast, narrow-screen layouts, accessible table scrolling, and safe Dashboard session-state handling.
- Hashlist upload controls use the same local-only and same-origin protections as other Dashboard mutations.
- Job controls and checkpoint operations are serialized to prevent overlapping state changes and stale responses.

## Verification

- CI includes regression coverage for CLI exports, transactional clear-history, format catalog, candidate budgets, private uploads, pause/resume, checkpoint recovery, and plaintext non-persistence.
- Portable Windows and Linux builds are smoke-tested for CLI behavior, adaptive formats, Dashboard health and assets, launcher behavior, and first-run audit database creation.
- Both extracted archives are verified again on clean runners before publication.
- SHA-256 checksums are generated from the final archives and verified before upload. A provenance manifest records the exact source commit and workflow run.

## Important notes

- These are portable console applications, not native desktop GUI installers.
- The Windows x64 executable is not code-signed; Windows SmartScreen may show an unknown-publisher warning.
- Linux executable is built on Ubuntu 22.04 and targets x86_64 systems with compatible glibc.
- The Dashboard in each application binds to localhost by default. GitHub Pages is a separate static download website and does not run the Python backend.
- The Rust backend is experimental and does not replace the default Python application. It has a narrower feature set; use Python for adaptive formats, LM, external-salt formats, the full Dashboard, and automatic Dashboard checkpoint restoration.
- Recovered plaintext is not retained in audit history by default.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
