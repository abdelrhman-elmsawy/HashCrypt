# HashCrypt launch readiness roadmap

Last reviewed: 2026-12-08
Base: `main` at `6359cdad0c11d08c0a9ec26bddf19fc4f62cb838` (PR #9 merged; post-merge CI green)
Post-merge CI: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47962420612
Post-merge portable verification: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47962420603 (Windows and Linux clean-runner checks green)
Reference: https://github.com/xismail606/Hash-Cracker

## Current verified status

- Full CI passed after PR #9 merge on `6359cdad` (2026-12-08): Python 3.9–3.13, Windows compatibility on Python 3.9 and 3.13, Rust tests on Ubuntu and Windows, Astro build and desktop/mobile browser tests, and source/wheel distribution builds. Run: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47962420612 (11/11 jobs successful).
- Post-merge portable release workflow passed on `6359cdad`: Windows x64 and Linux x86_64 executables built; bundled CLI/dashboard smoke tests passed; both uploaded archives were downloaded, extracted, and re-tested on fresh Windows and Linux runners. Run: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47962420603 (4 build/verification jobs successful; publish job skipped as intended).
- Portable smoke verification now checks first-run audit database creation under the configured external user-data directory, the expected SQLite tables, and data-file survival after the dashboard process exits. The Windows test also explicitly closes SQLite handles before temporary-directory cleanup.
- The release is a portable console application, not a native system installer. Upgrade means replacing the extracted app files while preserving the per-user data directory; removal means deleting the extracted app folder, with user data retained unless separately removed. These semantics are documented in `README-RELEASE.md`.
- Shared Python/Rust API v1 contract fixtures cover canonical hash, identify response shape, and versioned error envelopes. Backend-specific capabilities remain explicitly distinct and are not incorrectly forced into parity.
- Rust lifecycle coverage includes concurrent duplicate pause, resume, and cancel transitions, plus persisted checkpoint recovery and atomic rollback fault injection.
- PR #6 (Dependabot `lucide-react` update) remains closed without merging; its stale lockfile changes are not part of `main`.
- Python remains the feature-complete/default product. Rust remains incremental and must not be presented as feature-parity complete.

## Remaining work, prioritized

### P0 — release blockers

- [x] Extend Rust lifecycle race coverage. Concurrent duplicate pause, resume, and cancel requests each prove that one transition succeeds and the competing request receives a conflict. Windows and Ubuntu Rust CI passed.
- [x] Finish shared `/api/v1` contract verification. Both backends consume the same fixtures for hash, identify, and error-envelope expectations; backend-specific capabilities remain explicitly described.
- [x] Validate portable archives on separate clean Windows/Linux runners. Verify first-run data creation, launcher checks, and persistence outside the extracted application folder. Native installer/uninstaller testing is not applicable because this release does not ship an installer; portable upgrade/removal behavior is documented.
- [x] Complete the source/configuration security review for the current local-first release scope:
  - Flask local mode checks loopback Host and same-origin mutations.
  - Protected Flask mode fails closed unless exact hosts, Basic credentials (24+ character password), HTTPS, and same-origin mutations are configured; responses use private/no-store caching and HSTS over HTTPS.
  - Rust API binds to loopback only; configured bearer tokens require at least 32 bytes and are compared in constant time.
  - Request bodies, candidate counts, wordlist size/entries/files/aggregate storage are bounded; uploaded files use exclusive creation and restrictive POSIX permissions.
  - Audit databases use owner-only POSIX permissions; plaintext is not stored by default, and encrypted storage uses authenticated encryption.
  - Existing adversarial tests cover bad credentials, weak/missing protected-mode configuration, host allowlists, cross-origin mutations, oversized requests, upload quotas, path/symlink handling, candidate budgets, redaction, and token checks.
  - Operational caveat: do not expose the Rust API or local dashboard directly to a network; the Rust API has no remote deployment mode.
- [x] Full CI and both portable archive smoke suites are green on the verified commits above.

### P1 — feature parity (not required for a clearly scoped Python-led release)

- Current inventory against the reference README's 43-format table: HashCrypt has 29 candidate-search formats in both Python and Rust; 25 overlap the reference table, while SHA3-224, SHA3-384, BLAKE2b, and BLAKE2s are additional HashCrypt formats. The 18 reference formats not yet implemented for candidate search are: md5crypt, sha256crypt, yescrypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, ASP.NET Identity V3, scrypt, Argon2id, NetNTLMv1, NetNTLMv2, Kerberos 5 TGS-REP, Kerberos 5 AS-REP, and WPA/WPA2 PMKID/EAPOL.
- [ ] Port and validate those 18 missing formats in Python and Rust where appropriate. Separately evaluate formats outside the reference's 43-format table (for example BSDi, SQLite3, Cisco type 7/8/9, and DCC2) as future scope rather than counting them as current reference-parity blockers.
- [ ] Distinguish identify-only, verify-capable, and candidate-search-capable formats in the server-authoritative catalog. Never claim a format is searchable merely because it is recognized.
- [ ] Close Python/Rust parity gaps for salted/adaptive hashlist handling, mutation rules in asynchronous jobs and API, progress/ETA/benchmark, audit filters/stats/CSV/JSON edge cases, and encrypted plaintext unlock/session behavior.
- [ ] Expand frontend end-to-end coverage for major dashboard flows, accessibility, responsive behavior, theme persistence, validation/error paths, upload constraints, and backend adapter fallbacks.

### P2 — release quality

- [x] Prepare release notes/changelog and manually verify the Python package version (`pyproject.toml` and `hashcrypt/__init__.py` both `2.3.0`), README version, and portable release documentation. Frontend package version remains independently `0.1.0`.
- [ ] Add automated cross-file version consistency checks (including Cargo/frontend metadata) and verify version stamping in final archives.
- [ ] Add provenance/checksum generation and verify release artifacts from GitHub Releases.
- [x] Document supported OS/architectures, portable (non-installer) behavior, local-only dashboard/API constraints, limitations, and authorized-use workflows in the README and release guide.
- [ ] Keep remote Rust hosting disabled until independently reviewed TLS/reverse-proxy and token rotation design is implemented.

## Release gates

All P0 engineering gates are verified for a Python-led portable release. Post-merge CI and Windows/Linux clean-runner archive verification passed on `6359cdad`. The latest published GitHub Release remains `v2.2.2`; `2.3.0` is prepared but not published. Do not publish until the release owner confirms final notes, version, checksums, and exact artifact set. The current workflow builds and verifies archives without publishing on manual dispatch; publication requires an explicit `release: publish HashCrypt v...` commit on `main`. Do not describe the product as full Python/Rust parity: the P1 items remain open. Keep Python as the default backend.

## Time estimate

- Python-led stable portable release: approximately 1–3 focused engineering days for final release-note/version/checksum review and release-owner sign-off, assuming no new blocker appears.
- Full 43-format Python/Rust parity and comprehensive UI/API parity: a multi-week effort, depending on format compatibility findings and coverage depth.
