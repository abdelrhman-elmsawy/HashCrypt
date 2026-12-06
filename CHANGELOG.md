# Changelog

All notable HashCrypt changes are documented here.

## 2.2.2 — 2026-12-06

### Fixed
- Stage portable releases as drafts, upload Windows and Linux archives plus SHA-256 checksums, and publish only after all assets are attached. This avoids attempts to modify a published immutable release.
- Supersede the empty immutable `v2.2.1` release with `v2.2.2`, which carries the complete portable downloads.

## 2.2.1 — 2026-12-06

### Security
- Resolved all 13 CodeQL code-scanning alerts by restricting dashboard wordlist selection to server-indexed trusted files, hiding internal exception details from API responses, and granting CI jobs only the repository read permission they need.
- Added cross-platform path-normalization coverage for trusted wordlists on Windows and Linux.

### Fixed
- Added a protected remote dashboard mode with HTTP Basic Authentication, exact hostname allowlisting, HTTPS-only same-origin mutations, and non-cacheable responses.
- Hashlist CLI audit logging now explicitly opens and closes SQLite storage instead of treating `AuditDB` as a context manager; added an end-to-end persistence regression test.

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
