# HashCrypt launch readiness roadmap

Last reviewed: 2026-12-08
Release: [HashCrypt v2.3.0](https://github.com/abdelrhman-elmsawy/HashCrypt/releases/tag/v2.3.0) — published 2026-12-08
Release commit: `08b49367f90afa6beb2cb38f7434f836e49f5b46`
Final CI: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47964957420 (11/11 jobs successful)
Final portable builds, clean-runner verification, checksum generation/validation, and publication: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47964957396 (all 5 jobs successful)
Reference: https://github.com/xismail606/Hash-Cracker

## Current verified status

- Latest post-release security-boundary CI passed on commit `685d501771c5c8d28e10747a83e16f574d0b4827`: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47971560103 (11/11 jobs successful). This run includes the isolated Rust legacy-crypto compatibility module, the Python MD4 compatibility-only annotation, and `packaging/check_legacy_crypto_boundary.py`; the guard passed on Python 3.9–3.13, Rust tests passed on Ubuntu and Windows, frontend browser tests passed, and source/wheel distributions built successfully. This CI guard is not a CodeQL scan and does not establish that any CodeQL alerts were closed or resolved.
- Full CI passed on `df2ee1ba` (2026-12-08): Python 3.9–3.13, Windows compatibility on Python 3.9 and 3.13, Rust tests on Ubuntu and Windows, Astro build and desktop/mobile browser tests, source/wheel distribution builds, and release metadata consistency validation. Run: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47964021912 (11/11 jobs successful).
- Portable release workflow passed on `df2ee1ba`: Windows x64 and Linux x86_64 executables built; bundled CLI/dashboard smoke tests passed; both uploaded archives were downloaded, extracted, and re-tested on fresh Windows and Linux runners. Run: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47964022039 (4 build/verification jobs successful; publish job skipped because this was a verification run).
- GitHub Actions produced Windows and Linux build artifacts with artifact-level SHA-256 digests. The release workflow independently generated SHA-256 checksums for both final distributable archives and the provenance manifest, verified the checksum manifest, then published all four assets.
- The release metadata checker validates the Python version across `pyproject.toml`, `hashcrypt/__init__.py`, `README.md`, `README-RELEASE.md`, and `RELEASE-NOTES.md`, and validates SemVer independently for Rust and frontend packages. It is enforced by both CI and portable build workflows.
- Portable smoke verification checks first-run audit database creation under the configured external user-data directory, the expected SQLite tables, and data-file survival after the dashboard process exits. The Windows test explicitly closes SQLite handles before temporary-directory cleanup.
- The release is a portable console application, not a native system installer. Upgrade means replacing the extracted app files while preserving the per-user data directory; removal means deleting the extracted app folder, with user data retained unless separately removed. These semantics are documented in `README-RELEASE.md`.
- Shared Python/Rust API v1 contract fixtures cover canonical SHA-256 hash request/response, identify request/candidate, and versioned error envelopes. Backend-specific capabilities remain explicitly distinct.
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
- [x] Full CI and both portable archive smoke suites are green. The portable archive verification remains the successful `df2ee1ba` run above; the newer post-release security-boundary CI on `685d5017` also passed 11/11 jobs.

### P1 — feature parity (not required for a clearly scoped Python-led release)

- Current inventory against the reference README's 43-format table: HashCrypt has 29 candidate-search formats in both Python and Rust; 25 overlap the reference table, while SHA3-224, SHA3-384, BLAKE2b, and BLAKE2s are additional HashCrypt formats. The following 18 reference formats have recognition/identification support but are not yet implemented for candidate search: md5crypt, sha256crypt, yescrypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla, ASP.NET Identity V3, scrypt, Argon2id, NetNTLMv1, NetNTLMv2, Kerberos 5 TGS-REP, Kerberos 5 AS-REP, and WPA/WPA2 PMKID/EAPOL.
- [ ] Add and validate candidate-search implementations for those 18 already-recognized formats in Python and Rust where appropriate. Separately evaluate formats outside the reference's 43-format table (for example BSDi, SQLite3, Cisco type 7/8/9, and DCC2) as future scope rather than counting them as current reference-parity blockers.
- [ ] Distinguish identify-only, verify-capable, and candidate-search-capable formats in the server-authoritative catalog. Never claim a format is searchable merely because it is recognized.
- [ ] Close Python/Rust parity gaps for salted/adaptive hashlist handling, mutation rules in asynchronous jobs and API, progress/ETA/benchmark, audit filters/stats/CSV/JSON edge cases, and encrypted plaintext unlock/session behavior.
- [ ] Expand frontend end-to-end coverage for major dashboard flows, accessibility, responsive behavior, theme persistence, validation/error paths, upload constraints, and backend adapter fallbacks.

### P2 — release quality

- [x] Prepare release notes/changelog and verify the Python package version (`pyproject.toml` and `hashcrypt/__init__.py` both `2.3.0`), README version, and portable release documentation. Frontend and Rust package versions remain independently `0.1.0`.
- [x] Add automated cross-file version consistency checks, including independent Cargo/frontend SemVer validation; enforced in CI and portable build workflows.
- [x] Generate SHA-256 checksums for both distributable archives and verify the checksum manifest before release publication; attach a build provenance manifest identifying the source commit and workflow run.
- [x] Verify published GitHub Release `v2.3.0` is immutable, targets the release commit, and contains both platform archives, `SHA256SUMS.txt`, and `BUILD-PROVENANCE.txt`. Publication workflow completed successfully after clean-runner verification and checksum validation: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47964957396.
- [x] Document supported OS/architectures, portable (non-installer) behavior, local-only dashboard/API constraints, limitations, and authorized-use workflows in the README and release guide.
- [ ] Keep remote Rust hosting disabled until independently reviewed TLS/reverse-proxy and token rotation design is implemented.

## Release gates

All P0 engineering gates are verified for the published Python-led portable release. Windows/Linux clean-runner archive verification passed on `df2ee1ba`; the newer post-release security-boundary CI passed 11/11 jobs on `685d5017`. This is a scoped Python-led release, not full Python/Rust feature parity: the P1 items remain open. Keep Python as the default backend. The release workflow publishes only from an explicitly prefixed release commit on `main`, after both portable builds and clean-runner checks succeed.

## Time estimate

- Python-led stable portable release v2.3.0 was published on 2026-12-08; portable build verification, checksum validation, provenance generation, and publication completed successfully.
- Full 43-format Python/Rust parity and comprehensive UI/API parity: a multi-week effort, depending on format compatibility findings and coverage depth.


## Integration continuation — 2026-12-08

- Latest security-boundary CI run `47971560103` passed all 11/11 jobs on commit `685d501771c5c8d28e10747a83e16f574d0b4827`, including Rust tests on Ubuntu and Windows, Python 3.9–3.13, Windows Python compatibility, frontend build/browser tests, release distribution builds, and the legacy-crypto boundary guard.
- This successful CI validates the current code and its guardrails; it does not close the P1 feature-parity items above or establish that CodeQL alerts are resolved.
- Repository review found no open pull requests or issues. Several long-lived branches have diverged substantially from `main`; they are not safe to merge wholesale. Future work should be applied as small, reviewed commits directly to `main`, with CI required after each coherent change.
- Current integration priorities: (1) make format capability metadata consistent across Python, Rust, and the frontend adapter; (2) define and test shared mutation/job capability contracts; (3) close the documented Python/Rust hashlist, adaptive/salted, history, and checkpoint differences; (4) add end-to-end frontend coverage for those flows; (5) implement missing candidate-search formats only with vetted encodings, resource limits, shared known-answer vectors, and negative tests.
- No new release was published by this continuation. The published v2.3.0 remains the current release until a separate release request and release-gate review.
