# HashCrypt launch readiness roadmap

Last reviewed: 2026-12-29
Release: [HashCrypt v2.6.1](https://github.com/abdelrhman-elmsawy/HashCrypt/releases/tag/v2.6.1) — published 2026-12-29
Pre-release verified source commit: `d32a627`
Pre-release CI: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/52433426150 (13/13 successful)
Pre-release portable clean-runner verification: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/52433426144 (5/5 successful)
CodeQL: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/52433427209 (0 open alerts)
GitHub Pages deployment: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/52198714028 (successful)
Reference: https://github.com/xismail606/Hash-Cracker

## Current verified status

- Latest verified release/source commit: `91ba034af24fc2dc5204dd9c02f01d4b5b66af57`. CI [49452162543](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49452162543) passed **12/12 jobs**: Python self-tests **859/859** on each supported version (3.9–3.13), Astro desktop/mobile Playwright **162/162**, live Python/Rust browser integration **43/43**, Rust formatting/Clippy/crate tests on Windows and Ubuntu, and source/wheel distribution builds. Portable workflow [49452162423](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49452162423) passed **5/5 jobs**, including Windows/Linux portable builds, both clean-runner verifications, checksum/provenance generation, and GitHub Release publication.
- The published `v2.5.7` Release contains four assets: Windows x64 ZIP, Linux x86_64 tar.gz, `SHA256SUMS.txt`, and `BUILD-PROVENANCE.txt`. Python Jobs API now exposes create/list/detail/pause/resume/cancel/checkpoint-inspect/checkpoint-discard with stable IDs and server-owned checkpoints; Python remains single-worker-per-process, while Rust remains multi-job and loopback-only.
- No pull requests are currently open. Continue to integrate verified changes directly to `main`; do not force-update the branch or bypass failed checks.
- Astro is now the production dashboard shell staged and served by Flask, with the legacy Flask template retained only as a fallback when Astro assets are unavailable. This runtime migration does not mean every legacy workflow or backend/storage operation has reached full parity.
- The v2.4.0 release-source CI run `47984275863` passed all 11 jobs on commit `2f05d7be73ccd977d26035394d0d8ead54013966`: Python 3.9–3.13, Windows compatibility on Python 3.9 and 3.13, Rust tests on Ubuntu and Windows, Astro build and desktop/mobile Playwright tests, legacy-crypto boundary validation, source/wheel builds, and release metadata checks. This CI guard is not a CodeQL scan and does not establish that any CodeQL alerts were closed or resolved.
- The portable release workflow `47984275780` passed Windows x64 and Linux x86_64 builds, packaged CLI/dashboard smoke tests, clean-runner extraction and re-verification, SHA-256 manifest generation/validation, and publication (5/5 jobs successful).
- GitHub Pages deployment of `docs/site` completed successfully in run `47984275734` (1/1 job successful). The website obtains its download assets from the published GitHub Release; it does not host or emulate the local backend.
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
- [x] Full CI and both portable archive smoke suites are green on the v2.4.0 release source: CI 11/11 jobs and portable build/clean-runner/publication workflow 5/5 jobs succeeded.

### P1 — feature parity (verified for all in-scope dashboard workflows)

- Current inventory against the reference README's 43-format table: the baseline had 29 candidate-search formats in Python and Rust; 25 overlap the reference table, while SHA3-224, SHA3-384, BLAKE2b, and BLAKE2s are additional HashCrypt formats. The 2026-12-08 Python tranche now adds bounded single-target candidate verification for 14 of the 18 reference formats: md5crypt, sha256crypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA256, Django SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2id (also Argon2i/Argon2d), and NetNTLMv1/NetNTLMv2 challenge-response captures. WPA PMKID (22000) and WPA EAPOL (22000) candidate verification brought the total to 16 of 18; the new bounded Kerberos 5 TGS-REP and AS-REP (etype 23) verifiers complete all 18 reference formats. Django PBKDF2-SHA1 was added as an extra non-blocker format. Rust now has bounded candidate search for MD5-crypt, SHA-256crypt, scrypt, Argon2id/Argon2i/Argon2d, Joomla salted MD5, Django SHA-1 and PBKDF2-SHA1/SHA256, PBKDF2 MCF SHA-1/SHA-256/SHA-512, Drupal 7, ASP.NET Identity V3, NetNTLMv1 standard/ESS, NetNTLMv2, WPA PMKID, WPA EAPOL, Kerberos 5 TGS-REP, and Kerberos 5 AS-REP (etype 23). All Python-supported encoded candidate-search families are now ported to Rust; yescrypt remains identify-only. Rust NetNTLMv1 standard and Extended Session Security (ESS) support is implemented and covered by shared known-answer vectors. The WPA EAPOL verifier covers MIC versions 1, 2, and 3; the full 20-vector parity suite passed CI run [48206964724](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48206964724) on commit `c37a96673a915bab0dd417d31982d2363c47e86b` with all 11 jobs successful.
- [x] Port and parity-test the remaining Python-supported encoded format family in Rust: Argon2id, Argon2i, and Argon2d. Rust now has bounded PHC parsing and candidate verification for scrypt and all three Argon2 variants, with shared Python/Rust known-answer vectors, mixed hashlist/brute-force coverage, and 128-candidate ceilings. Keep Python as the feature-complete dashboard backend while broader API/frontend parity continues. Separately evaluate formats outside the reference's 43-format table (for example BSDi, SQLite3, Cisco type 7/8/9, and DCC2) as future scope rather than counting them as current reference-parity blockers.
- [x] Complete identify-only, verify-capable, and candidate-search classification across Python, Rust, and the frontend. Both backend catalogs expose `supports_hashing`, `identifiable`, `candidate_search`, `supports_hashlist`, and per-format `candidate_limit`; the shared frontend adapter normalizes all capability fields explicitly. Python exposes yescrypt, Apache APR1, SCRAM-SHA-256, MS Cache 2 (DCC2), MySQL 4.1+, and NTLM hash-pair signatures as `mode: identify` with search/hash-generation/hashlist disabled. Rust marks only raw digest formats as identifiable through its digest-shape identifier; salted/adaptive/encoded formats are not falsely advertised as identifiable. Tests cover Python recognition-only catalog entries, Rust per-mode flags, and frontend normalization.
- [x] Rust supports the eight fast salted formats and six adaptive formats (bcrypt, MD5-crypt, SHA-256crypt, SHA-512crypt, PHPass, and LM) in mixed hashlist and bounded brute-force search, with explicit target/candidate ceilings and matching API capability metadata. The implementation is on `main`; Python 3.9–3.13, Rust Ubuntu/Windows, Astro frontend, and release-distribution CI passed on 2026-12-08.
- [x] Add bounded mutation expansion to Rust async job creation before worker execution and checkpoint fingerprinting; checkpoint resume binds the expanded ordered candidate list.
- [x] Add matching Python/Rust history unlock and lock APIs with verified passphrases, 15-minute in-memory sessions, explicit plaintext opt-in, redacted defaults, and no-store responses; expose unlock/reveal/lock controls in the frontend.
- [x] Complete the shared audit-history clear migration: versioned Python/Rust endpoint, active-job guard, transactional deletion of audit rows and cached wordlist statistics, adapter support, and explicit Astro confirmation. CI run [48233779440](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48233779440) passed all 11/11 jobs.
- [x] Verify the active-job History-clear guard against real Python and Rust processes: pause a live Python session and a Rust async job, confirm `/api/v1/history/clear` returns HTTP 409, end the activity, then clear successfully. The same live flows verify post-clear History refresh, empty JSON export and header-only CSV. CI [48927889560](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48927889560) passed the 11/11 live browser suite.
- [x] Verify combined History filter parity against real Python and Rust processes: algorithm, case-insensitive status, target substring, inclusive UTC date range, bounded result limit, all-time summary stats, matching JSON export, and HTTP 400 for invalid algorithm/status/search/date/range/history-limit/export-limit inputs. CI [48929540870](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48929540870) passed all jobs, including 11/11 live browser tests.
- [x] Align Python, Rust, and frontend capability metadata for actual salted/adaptive hashlist support. Python advertises single-format salted hashlists and keeps adaptive hashlists disabled; Rust advertises salted/adaptive hashlists with explicit target ceilings. The API now separates `hashlist_target_limit` from `candidate_limit`, and adapter/Python/Rust tests cover the backend differences.
- [x] Add real Astro-to-Python/Rust salted-digest vectors for `sha256_pass_salt` and `sha256_salt_pass`, confirming append/prepend ordering, required salt UI hints, independently computed expected digests, and HTTP 400 for empty/oversized salt or salt attached to raw SHA-256. Verified in CI run [48921426097](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48921426097); broaden coverage to all advertised salted algorithms and session/brute-force paths remains open.
- [x] Restore Python `/api/v1/identify` coverage for high-confidence structural signatures and render backend capability truthfully in Astro. Python live/self-tests cover the declared signature families, ambiguous Joomla/NTLM and generic PBKDF2 results, all six shared raw-digest collision lengths, malformed signatures and input boundaries. Rust remains explicitly raw-hex-only and rejects encoded signatures with a clear error. CI [49402030911](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49402030911) passed; structured Rust identification remains intentionally unsupported unless separately implemented and reviewed.
- [x] Add bounded Rust candidate search for MD5-crypt, SHA-256crypt, scrypt PHC, Argon2id/Argon2i/Argon2d, Joomla salted MD5, Django SHA-1/PBKDF2-SHA1/PBKDF2-SHA256, PBKDF2 MCF SHA-1/SHA-256/SHA-512, Drupal 7, ASP.NET Identity V3, NetNTLMv1 standard/ESS, NetNTLMv2, WPA PMKID, WPA EAPOL, Kerberos 5 TGS-REP, and Kerberos 5 AS-REP (etype 23). Encoded targets are search-only and capped at 128 targets/candidates; hash generation remains disabled. Unit tests cover known-answer vectors, hashlist use, malformed encodings, and excessive work factors.
- [x] Add bounded Rust synthetic benchmark API and Astro adapter/UI parity for raw digest formats; benchmark work runs outside the async runtime and never writes audit history.
- [x] Complete remaining progress/ETA parity and audit stats/CSV/JSON schema edge-case coverage. The shared adapter rejects impossible progress and inconsistent counters, validates nonnegative safe statistics, and checks report totals, success-rate arithmetic, ISO date ranges, contiguous daily rows, and export envelope/row schemas. Regression tests cover malformed payloads; CSV browser coverage verifies formula-injection protection.
- [x] Port the Flask dashboard's persisted dark/light theme into Astro, retaining the `hashcrypt-theme` storage key, dark default, accessible toggle state, and pre-hydration restoration. CI run [48235013927](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48235013927) passed all 11/11 jobs.
- [x] Complete Flask-to-Astro job-creation parity for supported Python/Rust workflows: Astro starts Python single-target sessions through `POST /api/v1/session/start` and Python multi-target hashlist sessions through `POST /api/v1/session/hashlist/start`; Rust creates async hashlist jobs through `POST /api/v1/jobs/hashlist`. Both backends accept opaque saved-library IDs instead of filesystem paths. Rust hashlist jobs expose target/match counts, pause/resume/cancel controls, and resumable checkpoints that store target identities and candidate indexes without candidate plaintext. Mixed-format search is covered on both backends; Rust enforces 100,000 ordinary targets, 128 salted targets, and 128 targets/candidates for adaptive or encoded formats. Python retains its existing single-format salted hashlist support and does not advertise adaptive hashlist support. CI run [48241565285](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48241565285) passed all 11/11 jobs, including Rust on Windows/Ubuntu, Python 3.9–3.13, Windows compatibility, Astro desktop/mobile Playwright tests, and source/wheel builds.
- [x] Expand frontend end-to-end coverage for major dashboard flows, accessibility, responsive behavior, validation/error paths, upload constraints, and backend adapter fallbacks. The Astro suite covers hash analysis, mutation, Python/Rust jobs, checkpoints, wordlists, audit history/unlock/export/clear, analytics, benchmarks, theme, navigation, and changelog; it checks accessible names/landmarks, tablet compact-navigation labels, mobile keyboard behavior, 320–768px overflow, malformed API responses, and upload limits. Latest desktop/mobile Playwright: **158/158**, CI [49403761361](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49403761361).

### P2 — release quality

- [x] Prepare release notes/changelog and verify the Python package version (`pyproject.toml` and `hashcrypt/__init__.py` both `2.4.0`), README version, and portable release documentation. Frontend and Rust package versions remain independently `0.1.0`.
- [x] Add automated cross-file version consistency checks, including independent Cargo/frontend SemVer validation; enforced in CI and portable build workflows.
- [x] Generate SHA-256 checksums for both distributable archives and verify the checksum manifest before release publication; attach a build provenance manifest identifying the source commit and workflow run.
- [x] Verify published GitHub Release `v2.4.0` is immutable, targets release commit `2f05d7be73ccd977d26035394d0d8ead54013966`, and contains Windows/Linux archives, `SHA256SUMS.txt`, and `BUILD-PROVENANCE.txt`. Publication completed after clean-runner verification and checksum validation: https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47984275780.
- [x] Document supported OS/architectures, portable (non-installer) behavior, local-only dashboard/API constraints, limitations, and authorized-use workflows in the README and release guide.
- [ ] Keep remote Rust hosting disabled until independently reviewed TLS/reverse-proxy and token rotation design is implemented.

## Release gates

The next patch version after the published `v2.5.3` is `v2.5.4`. The current main integration records **30 Verified / 0 Partial / 1 no-migration-required** across the 31-row behavior inventory. The fully verified implementation commit `b3e79790cb855717e7640384d42655c2c7e0284c` passed CI **12/12**, CodeQL **4/4**, and Windows/Linux portable builds plus both clean-runner verifications. The subsequent documentation-only parity-close commit is `66aa25abf24066a1b5fc59a17d729cf3fdd1f3b2`; its CI run `49405627891` is still awaiting the live Python/Rust integration job at the time this roadmap entry was prepared. Python remains the default, feature-complete backend; Rust is experimental, bounded, and loopback-only. Versioned metadata is being prepared in a non-publishing commit. The public Release remains `v2.5.3`; no release-prefixed commit, tag, draft, or new public release is created during preparation.

## Remaining release work

- Commit the synchronized v2.5.4 version metadata, release guide, release notes, changelog, and this readiness update directly to `main` using a non-publishing commit message.
- Require that preparation commit's CI and Windows/Linux portable build plus clean-runner verification to pass. Confirm release metadata checks and archive version names match `2.5.4`.
- Only after the explicit publication go-ahead, create the separate release-prefixed commit on `main`; the workflow will then build, verify, attach Windows/Linux archives, SHA-256 checksums and build provenance, and publish the matching tag.
- Remote Rust hosting remains intentionally disabled until an independent TLS/reverse-proxy and token-rotation security review is approved. It is not part of this local-first release.


## Integration continuation — 2026-12-09

- NetNTLMv1 standard and Extended Session Security (ESS) candidate verification is implemented in Rust, including malformed-input handling, negative verification, and bounded brute-force coverage. The shared Python/Rust encoded fixture retains 20 vectors across 15 handlers, including both NetNTLMv1 variants, scrypt, Argon2id/i/d, WPA PMKID, and all three WPA EAPOL MIC versions; dedicated Python and Rust known-answer tests now also cover Kerberos 5 TGS-REP and AS-REP etype 23. The shared adaptive fixture covers six formats including MD5-crypt and SHA-256crypt.
- MD5-crypt, SHA-256crypt, and scrypt are implemented in Rust with bounded dictionary/hashlist/brute-force and async/API candidate search, strict target/work-factor validation, and shared known-answer vectors.
- Argon2id, Argon2i, and Argon2d candidate verification is implemented in Rust with bounded PHC parsing, version validation (16/19), `t` (1–3), memory (1–65,536 KiB), parallelism (1–4), salt/output bounds, 128-candidate ceilings, mixed hashlist/brute-force integration, API capability metadata, malformed/work-factor rejection, and three shared Python/Rust vectors. CI run `48203276992` passed all 11/11 jobs on commit `34198e3091125d811b23d5e6898f680e6543f9a0`, including Rust tests on Windows and Ubuntu, Python 3.9–3.13, Windows compatibility, Astro browser tests, SQLite interoperability, and release distribution builds.
- All 18 reference-table candidate-search formats are now implemented in both Python and Rust, including bounded Kerberos 5 TGS-REP/AS-REP etype-23 verification. CI run [48220764471](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48220764471) passed all 11/11 jobs on commit `caf4f963b6d5a6611687ce6f653a88b948362b2e`, including Rust tests on Windows and Ubuntu, Python 3.9–3.13, Windows compatibility, Astro browser tests, and release distribution builds.
- Astro Audit History now derives its algorithm options from the backend capability catalog. Rust history and export filters now normalize algorithm aliases, case-insensitive statuses, trimmed search/date values, and reject unknown algorithms consistently with Python. CI run [48221979907](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48221979907) passed all 11/11 jobs on commit `37f542beca71375c0ff40e5a2f05169ceeaaa1ac`, including 64 desktop/mobile browser tests and Rust history-filter tests on Windows and Ubuntu.
- Audit History now explicitly labels summary cards as all-time totals, independent of filters. The mobile Changelog navigation test now waits for a React hydration-ready marker before interacting; CI run [48223222056](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48223222056) passed all 11/11 jobs on commit `253fd168fff639ad306f54d4bde1cc80e794944d`, including 64 desktop/mobile browser tests with no flaky retry.
- Remaining work is broader frontend accessibility/error/responsive coverage, final documentation and contract parity checks, extended packaging validation beyond the portable checks recorded below, and review of formats outside the reference table. Rust remote hosting remains blocked and loopback-only.

## Integration continuation — 2026-12-08

- Latest release-source CI run `47984275863` passed all 11/11 jobs on commit `2f05d7be73ccd977d26035394d0d8ead54013966`, including Rust tests on Ubuntu and Windows, Python 3.9–3.13, Windows Python compatibility, frontend build/browser tests, release distribution builds, and the legacy-crypto boundary guard.
- This successful CI validates the current code and its guardrails; it does not close the P1 feature-parity items above or establish that CodeQL alerts are resolved.
- Repository review found no open pull requests or issues. Several long-lived branches have diverged substantially from `main`; they are not safe to merge wholesale. Future work should be applied as small, reviewed commits directly to `main`, with CI required after each coherent change.
- Current integration priorities: (1) make format capability metadata consistent across Python, Rust, and the frontend adapter; (2) define and test shared mutation/job capability contracts; (3) close the documented Python/Rust hashlist, adaptive/salted, history, and checkpoint differences; (4) add end-to-end frontend coverage for those flows; (5) evaluate additional candidate-search formats outside the current 43-format reference table only with vetted encodings, resource limits, known-answer vectors, and negative tests.
- The v2.4.0 release is already published and immutable. No duplicate release is needed; the next release must follow a new scope and a fresh release-gate review.


## Integration continuation — 2026-12-09 (audit export page-size parity)

- Fixed an Astro/legacy adapter defect where the table's selected 25/50/100-row page size was reused for CSV/JSON downloads, silently truncating exports.
- Both shipped adapter copies now preserve table pagination for history reads while requesting the API's bounded 1,000-row maximum for exports; the two adapter files are byte-identical.
- Added a regression assertion that supplies a 25-row table limit and verifies the export request still asks for 1,000 rows. The Playwright CSV export test checks the same contract.
- CI run [48224768816](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48224768816) passed all 11/11 jobs on commit `2ef9a3e4951fa894aa28fa8a61db684ef2599a79`, including Python 3.9–3.13, Windows compatibility, Rust tests on Ubuntu and Windows, and Astro desktop/mobile browser tests.
- Portable build run [48224768830](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48224768830) passed Windows and Linux builds plus clean-runner verification for both platforms. The optional publish step was skipped; no new release was created.
- Rust remote hosting remains **NOT READY**. Keep the loopback-only bind restriction; the security review and threat model document the missing remote TLS/proxy trust, identity/authorization, rate-limit, and operational gates.


## Integration continuation — 2026-12-09 (format capability classification)

- Added the independent `identifiable` capability to Python and Rust format catalogs and normalized it in both frontend adapters.
- Python now explicitly lists six recognition-only signatures (yescrypt, Apache APR1, SCRAM-SHA-256, MS Cache 2, MySQL 4.1+, and NTLM hash-pair captures) with candidate search, digest generation, and hashlist support disabled.
- Rust catalog identifies only raw digest formats; salted/adaptive/encoded entries do not claim identifier support. Python, Rust, and frontend regression tests cover these distinctions.
- Changes were committed directly to `main`; the newest CI run must pass before this roadmap item is treated as fully verified.


## Integration continuation — 2026-12-09 (live job metrics and audit export integrity)

- Rust live job status now reports `elapsed_seconds`, `rate_per_second`, and `eta_seconds`; the jobs collection merges process-local live records with persisted snapshots so active jobs are not mislabeled `interrupted`. Persisted-only jobs remain interrupted and do not claim live metrics.
- Astro Audit Jobs prefers server-authoritative live metrics and retains a client-side rate/ETA fallback only when the server does not provide a usable rate.
- Fixed CSV export encoding to emit a real UTF-8 BOM and CRLF line endings; regression coverage verifies both byte-level properties and retains the spreadsheet formula-injection guard.
- Added Rust audit-history assertions for aggregate stats, safe default JSON export fields, redaction of private metadata, and plaintext inclusion only after a valid unlock.
- CI run [48227509174](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48227509174) passed all 11/11 jobs, including Rust tests on Ubuntu and Windows, Python 3.9–3.13, Windows compatibility, Astro desktop/mobile browser tests, and source/wheel distribution builds.
- The API contract now documents live job metrics and the distinction between current-process jobs and persisted interrupted snapshots. Remote Rust hosting remains **NOT READY**; preserve loopback-only binding until the documented TLS/proxy trust, identity/authorization, rate-limit, and operational gates are implemented and tested.

## Integration continuation — 2026-12-09 (accessibility, validation, and CI 1720)

- Mobile navigation now restores keyboard focus to its menu trigger when dismissed with Escape; the browser test verifies the Escape behavior and correctly leaves focus on the destination after normal in-page navigation.
- Backend connection-state changes are announced through a polite, atomic live region. Regression coverage checks the announcement attributes.
- Responsive browser coverage now checks for horizontal overflow at 320, 390, and 640 CSS-pixel viewport widths.
- Wordlist upload tests cover the 10 MiB file limit, 4 KiB entry limit, and malformed UTF-8. Invalid UTF-8 now produces a readable validation message rather than a raw decoder exception.
- Audit JSON/CSV download cleanup now delays Blob URL revocation to avoid interrupting downloads on mobile browsers.
- CI run [48230458009](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48230458009) passed all 11/11 jobs on the current main integration state: Rust tests on Ubuntu and Windows, Python 3.9–3.13, Windows compatibility, Astro build and desktop/mobile Playwright tests, and source/wheel distribution builds. No new release was published by this run.
- Remaining frontend work is broader full-workflow accessibility and responsive/error-path coverage, including theme persistence and backend adapter fallbacks. Flask remains the default full-featured dashboard; the Astro migration is not complete.
- Rust remote hosting remains **NOT READY**. Keep the API loopback-only until the separately documented TLS/reverse-proxy trust, identity/authorization, rate-limit, and operational gates are reviewed and tested.

- Audit-history clearing is now available through the shared versioned API and Astro confirmation flow. CI run [48233779440](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48233779440) passed all 11/11 jobs, including Python API tests, Rust active-state guard tests, and desktop/mobile Playwright confirmation/cancellation coverage.

- Astro theme parity is now implemented and verified: dark/light token palettes, persisted preference restoration before hydration, accessible toggle, and mobile toolbar layout. CI run [48235013927](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48235013927) passed all 11/11 jobs.
- Shared audit-history clear adapter contract tests now verify Python/Rust success envelopes and reject backend mismatches, negative counts, and non-integer counts. CI run [48235554390](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48235554390) passed all 11/11 jobs.


## Integration continuation — 2026-12-09 (Astro Python session controls)

- Astro Python live-session controls now include bounded brute-force character set and length configuration, candidate-budget estimate and auto-fit, worker limit, and optional dictionary mutation rules.
- Adapter and Playwright coverage verifies request bounds, auto-fit calculations, worker configuration, mutation rules, and the actual versioned Python session start payload on desktop and mobile.
- CI run [48306847550](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48306847550) passed all 11/11 jobs, including Astro desktop/mobile browser tests, Rust Windows/Ubuntu tests, Python 3.9–3.13, Windows compatibility, and distribution builds.
- This is a verified increment to the Flask-to-Astro migration, not completion of full feature parity. Astro is the production dashboard shell served by Flask; the legacy Flask template is a fallback when Astro assets are not staged. Remaining migration work includes a user-facing, safely constrained backend-selection flow, verified storage/data continuity across supported operating modes, and end-to-end parity for every legacy operational workflow. Remote Rust hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-09 (Python checkpoint discard safety)

- Astro now exposes an explicit discard action for a validated saved Python-session checkpoint. The versioned endpoint is `POST /api/v1/session/checkpoint/discard`; it rejects starting, running, stopping, and paused sessions with HTTP 409, returns an idempotent boolean result, and sends no-store/nosniff headers.
- Added API-adapter regression cases for wrong API versions, backend mismatches, and non-boolean discard results.
- Added desktop/mobile Playwright coverage for queued/cancelling transition states (no start/resume/discard controls), confirmation cancellation, successful discard, and a race where the backend rejects a discard because an audit became active after the UI read.
- This closes a narrow checkpoint-control parity gap in Astro; it does not complete the Flask-to-Astro migration. Flask remains the default full-featured dashboard, and Rust remote hosting remains **NOT READY** and loopback-only.


## Python live-session contract hardening — 2026-12-09

- The Astro backend adapter now validates Python live-session state against the shared progress/ETA contract: recognized lifecycle states, safe nonnegative counters, bounded progress percentages, nonnegative elapsed/rate/ETA metrics, worker limits, boolean match state, and consistent target/match counts.
- Adapter regression tests reject negative or non-finite metrics, invalid worker limits, impossible progress, unknown states, malformed match flags, unsafe counters, and match counts exceeding target counts.
- This closes a client-side validation gap; it does not complete Flask-to-Astro feature migration or make Rust remote hosting ready.


## API parity hardening continuation — 2026-12-09

- Hardened the shared frontend job normalizer so negative/unsafe counters, impossible completed-versus-total progress, out-of-range percentages, and inconsistent target/match counts are not presented as valid metrics.
- Tightened report contract validation for safe nonnegative totals, recovered/failed arithmetic, bounded and mathematically consistent success rates, unique algorithm aggregates, valid ISO calendar dates, contiguous daily rows, and exact report-period boundaries.
- Added regression cases for malformed progress and report payloads. The corresponding Python and packaged dashboard adapter copies must remain byte-identical; completion remains pending CI verification.


## API contract and local-bind verification — 2026-12-09

- CI run [48400637958](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48400637958) passed all 11 jobs on commit `16059d33d3d8e17ec1387a27a076c3ddb84e3a6c`: Python 3.9–3.13, Windows compatibility, Rust Windows/Ubuntu, Astro desktop/mobile browser tests, and release-distribution builds.
- The portable workflow [48400637785](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48400637785) passed Windows/Linux builds and clean-runner verification. Publication was skipped because this was not a release-tagged source commit.
- The Rust CLI's `--bind` option is guarded at runtime: only IPv4/IPv6 loopback addresses are accepted; wildcard and LAN interfaces are rejected. A focused unit test now protects this boundary. Remote Rust hosting remains disabled; this test does not constitute a remote deployment design review or authorization to expose the API.


## Frontend error-path coverage — 2026-12-09

- Added a desktop/mobile Playwright regression case proving that an invalid analytics report date range is rejected by the shared adapter, announced as an accessible alert, and never rendered as a valid chart.
- The broader frontend end-to-end, accessibility, responsive, validation, upload, and adapter-fallback inventory remains open; this targeted case is one increment, not completion of the entire coverage item.


## Remote Rust hosting security decision — 2026-12-09

**Decision: NOT READY. Keep the Rust API loopback-only. Do not expose it through a public interface or reverse proxy.**

Verified current safeguards:
- The Rust CLI rejects non-loopback `--bind` addresses; unit tests cover IPv4/IPv6 loopback acceptance and wildcard/LAN rejection.
- When configured, `HASHCRYPT_API_TOKEN` must contain at least 32 bytes and bearer-token comparison is constant-time.
- The request middleware rejects non-local Host values and cross-origin mutation requests.
- The API has no remote deployment mode or in-process TLS listener.

Remote deployment blockers:
- Bearer authentication is optional in local mode and there is no mandatory remote-auth mode.
- There is no reviewed trusted-proxy boundary or strict forwarded-header policy; current Host/Origin checks intentionally assume direct local access.
- There is no token rotation/revocation lifecycle, overlap window, or operational secret-management design.
- TLS termination, certificate renewal, external rate limiting, proxy request-size/time limits, and remote abuse monitoring are not implemented as a supported deployment profile.

Before reconsidering remote hosting, produce and independently review a deployment threat model and implement a fail-closed profile requiring TLS at a trusted proxy, loopback-only upstream connectivity, strict proxy/header allowlists, mandatory rotatable credentials, CSRF/CORS policy, rate/concurrency/resource quotas, secret-safe logs, and adversarial integration tests. No remote bind or proxy support is authorized by this review.


## Astro runtime packaging integration — 2026-12-09

- Flask serves the production Astro index, changelog, and emitted static assets from `hashcrypt/static/astro`; the legacy template remains a fallback only when no Astro build has been staged.
- A deterministic staging script and Python package-data/manifest inclusion make wheels, source distributions, and PyInstaller portable builds carry the Astro output.
- CI builds Astro once, shares that artifact with the Python package matrix, tests the installed wheel outside the repository, and validates built assets through Flask's test client.
- Windows and Linux portable workflows build and stage Astro before freezing the application; portable smoke tests require the Astro page, changelog, backend adapter, CSS, and JavaScript to be served successfully.
- Feature-level parity remains in progress: this closes the production delivery/runtime shell gap, but does not claim every legacy Flask workflow or full Rust/Python feature parity is complete.


## Status reconciliation — 2026-12-10

- The scoped implementation increments recorded above are present on `main`; the latest CI and CodeQL workflow runs completed successfully (see the run links under Current verified status).
- The Astro runtime/package-delivery shell is integrated, and the dashboard currently discovers the backend through its configured API base URL. It does not yet provide a complete user-facing backend switch. Do not add a switch that bypasses the same-origin/local-only security model.
- Treat Flask-to-Astro as **runtime integrated, feature migration still in progress**. Before calling it complete, inventory every remaining legacy operational view and verify end-to-end behavior, saved-data continuity, and supported Python/Rust capability differences in the packaged app.
- The scoped checklist entries for candidate-search formats, Rust salted/adaptive workflows, async mutation, history unlock, and frontend coverage describe completed increments. They must not be interpreted as a claim of complete Python/Rust product parity across every format, workflow, storage mode, or deployment model.
- Rust remote hosting remains **NOT READY**. Keep the listener loopback-only; do not enable public bind, proxy deployment, or a release path that exposes the API until the independent threat-model/design review and its required implementation/tests are complete.


## Integration continuation — 2026-12-10 (Astro navigation state and browser regression)

- Fixed active-section synchronization for the Security navigation hash. Browser back/forward synchronization now recognizes the Security section instead of falling back to Overview.
- Updated the desktop/mobile navigation regression test to open the mobile menu before selecting hidden navigation links. Stabilized the history-expiry test so the expected immediate relock does not make Playwright wait on a checkbox that is removed during the same state transition.
- CI run [48423165620](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48423165620) passed all 11/11 jobs: Astro desktop/mobile browser tests, Python 3.9–3.13, Rust Windows/Ubuntu, Windows compatibility, and source/wheel distribution builds.
- Portable workflow [48423165581](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48423165581) passed both Windows/Linux builds and both clean-runner verification jobs. Its publication job was correctly skipped because this was not a release-tagged source commit; no new release was created.
- This closes the current active-navigation regression and verifies the targeted history-expiry test. It does not complete the broader Flask-to-Astro feature migration or authorize remote Rust hosting; the migration and loopback-only security decision remain as documented above.


## Storage-directory parity increment — 2026-12-10

- Rust's `default_data_dir()` now matches Python's per-user data-directory resolution for explicit `HASHCRYPT_DATA_DIR`, Windows Local/AppData, macOS Application Support, XDG, and home-directory fallback.
- Rust saved-wordlist storage is now rooted in that application-data directory rather than the audit database's parent. This preserves Python/Rust wordlist-library continuity when an existing checkout-level legacy audit database is selected.
- Rust also detects the existing source-checkout `data/audit_log.db` fallback used by Python when no explicit override is configured.
- Added Rust regression tests for both legacy DB path detection and the application-data wordlist root.
- Backend selection remains hidden until broader workflow and checkpoint parity is verified; Rust remote hosting remains loopback-only.


## Storage-directory parity verification — 2026-12-10

- The Python and Rust backends now use the same per-user application-data directory convention for dashboard wordlists and related mutable application data: explicit `HASHCRYPT_DATA_DIR`, Windows Local/AppData, macOS Application Support, XDG, then the home-directory fallback.
- Rust saved-wordlist storage is no longer derived from the audit database's parent directory. This prevents a legacy source-checkout `data/audit_log.db` from splitting the Python and Rust wordlist libraries.
- Rust preserves the same existing checkout-level legacy audit database fallback as Python when no explicit data-directory override is set. No existing database is moved, copied, or deleted.
- Regression tests cover legacy database detection and the application-data wordlist root. The first Windows run exposed a test-only comparison against a non-canonical temporary path; the assertion was corrected to compare canonical paths.
- CI run [48425722910](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48425722910) passed all 11/11 jobs, including Rust tests on Windows and Ubuntu, Python 3.9–3.13, Windows compatibility, Astro desktop/mobile browser tests, and source/wheel distribution builds.
- Portable workflow [48425165842](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48425165842) passed Windows/Linux portable builds and clean-runner verification. Its release-publication job was not run for this non-release commit; no new release was created.
- This closes the identified default data-directory mismatch. It does not complete backend-selection parity or shared checkpoint semantics; keep the backend switch unavailable until those are verified. Rust remote hosting remains loopback-only.


## Checkpoint semantics audit — 2026-12-10

- Audited the Python dashboard checkpoint lifecycle and the Rust async-job checkpoint lifecycle before attempting backend-selection work.
- Python dashboard checkpoints are stored as a versioned JSON envelope at `dashboard_checkpoint.json` in the shared application-data directory. They contain the validated search configuration, phase and offsets, input-file signatures, and (for hashlist) verified target-to-candidate offsets. Candidate plaintext is reconstructed from the trusted input files; the checkpoint does not store recovered plaintext.
- Python checkpoint writes are atomic (same-directory temporary file, fsync, replace), bounded to 1 MiB on load, and protected with owner-only POSIX file permissions. The API exposes validated metadata, resume, and idle-only discard. Dictionary/brute-force and hashlist checkpoints share this file but have different validation rules.
- Rust async-job checkpoints are versioned `JobCheckpoint` records stored in SQLite `async_jobs.checkpoint_json`. They bind progress to the exact ordered candidate list using a SHA-256 fingerprint, persist progress snapshots during execution and on pause/terminal transitions, and deliberately omit recovered candidate plaintext from durable storage. Resuming requires the caller to supply the original ordered candidates again.
- These are not interchangeable serialized formats: Python stores a resumable dashboard search configuration and derives candidates from trusted saved inputs; Rust stores an async-job cursor bound to an externally supplied candidate vector. Both currently use a local version value of 1, but those version numbers do not represent a shared schema.
- Decision: do not convert or overwrite either backend's existing checkpoints, and do not claim cross-backend checkpoint portability. Backend selection must remain unavailable until the product defines whether it promises same-backend resume only or genuine cross-backend resume, then implements an explicit versioned adapter/migration with integrity checks and non-destructive compatibility tests.
- Remaining parity gaps to resolve: a unified lifecycle/capability contract for inspect, pause, resume, cancel, and discard; consistent persistence guarantees and crash windows; explicit handling of missing/changed candidate sources; and regression tests for restart recovery, malformed/tampered metadata, and non-destructive handling of legacy checkpoints.
- This is an investigation and design decision, not completion of checkpoint parity. Rust remote hosting remains **NOT READY** and loopback-only.

## Flask-to-Astro operational workflow inventory — 2026-12-10

The legacy dashboard template and its browser controller were compared against the Astro production shell, React workspaces, shared backend adapter, and Playwright coverage.

| Legacy dashboard responsibility | Astro owner | Verification present |
|---|---|---|
| Hash identification, digest calculation, format catalog, theme, navigation and security status | `DashboardShell` | Identify/hash API tests, theme persistence, keyboard/mobile navigation, capability and connection-state tests |
| Single-target Python audit, hashlist audit, dictionary/brute-force settings, mutation rules, pause/resume/stop, saved Python checkpoint actions | `PythonSession` | Python live-session, start-from-wordlist, mixed hashlist, queued/cancelling controls, checkpoint resume/discard and conflict tests |
| Rust async-job create/list/detail, hashlist jobs, pause/resume/cancel and exact-candidate checkpoint resume | `AuditJobs` | Rust job creation, hashlist creation, detail/control, live metrics, capability-gating and exact-candidate resume tests |
| Import, preview, save, list, load and delete wordlists | `Wordlists` | Local import, server library CRUD, malformed/oversized/binary input tests |
| Mutation candidate expansion and transfer into audit workflows | `MutationWorkspace` | Mutation success, validation-error and candidate-transfer tests |
| Audit filters, encrypted-value unlock/lock, clear, CSV and JSON export | `AuditHistory` | Python/Rust history filters, unlock expiry, plaintext gating, confirmation, JSON and spreadsheet-safe CSV tests |
| Daily/algorithm reporting | `Analytics` | Report periods, chart data and invalid date-range error-path tests |
| Non-persistent synthetic benchmark | `Benchmark` | Python and Rust benchmark tests, including bounded algorithms and no audit-history writes |

The inventory confirms that every major user-facing dashboard section has an Astro counterpart and that targeted browser coverage exists for the listed workflows. It is not a claim that all backend semantics are interchangeable or that every packaged operating mode has complete end-to-end parity. The legacy Flask template remains a fallback when Astro assets are not staged; packaged production builds stage and serve the Astro application.

### Remaining migration gates

- Keep the user-facing backend switch unavailable. The adapter reports backend capabilities and the UI gates actions accordingly; do not present Rust as feature-complete or bypass the local-only security model.
- Complete packaged end-to-end scenario coverage for saved-data continuity across Python and Rust operation, including wordlist library, audit history, encrypted-history unlock, checkpoint recovery, cancel/pause transitions, and restart behavior.
- Keep checkpoint resume same-backend only. Python dashboard checkpoints and Rust job checkpoints are different schemas and candidate-source models; no cross-backend conversion is implemented or promised.
- Keep Rust remote hosting **NOT READY** and loopback-only. A user-facing backend switch or remote deployment must not be added until the separate security and capability gates are met.

This inventory narrows the remaining Flask-to-Astro work from missing top-level screens to backend-mode, storage, lifecycle and packaged-workflow parity. It does not close the migration item by itself.


## Integration continuation — 2026-12-10 (portable data continuity)

- Extended the packaged smoke test beyond first-run database creation and wordlist persistence. It now uploads, lists, reads, and deletes a saved wordlist; runs a real successful CLI audit into the same external application-data directory; restarts the packaged dashboard; and verifies that the audit row remains available through the versioned History API.
- The smoke test also asserts that recovered plaintext remains absent from the default History response and from the stored plaintext column when the operator has not explicitly enabled plaintext storage.
- The packaged smoke test passed on both Windows and Linux builds and again on separate clean Windows/Linux runners. CI run [48439235901](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48439235901) passed all 11/11 jobs; portable run [48439235998](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48439235998) passed all four build/verification jobs. Release publication was correctly skipped for this non-release commit.
- This verifies Python-led packaged wordlist and audit-history continuity across restart. It does not yet verify encrypted-history unlock continuity in the packaged binary, nor does it make Python and Rust checkpoint payloads portable. Continue the packaged parity scenarios and checkpoint lifecycle contract work before exposing backend selection.
- Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (encrypted-history package verification)

- Extended the portable smoke test with an encrypted audit fixture in the configured external data directory. After restarting the packaged dashboard, the test verifies that the encrypted row is listed without plaintext, a wrong passphrase is rejected with HTTP 401, a correct passphrase creates a short-lived unlock session, and the expected plaintext is returned only with that session token.
- The smoke test then locks the history session and verifies that the same token can no longer reveal plaintext. SQLite assertions confirm that plaintext remains NULL and only the authenticated ciphertext is stored.
- The first clean Linux run exposed a missing verifier-only dependency: the test process imports the source storage module to seed an encrypted fixture, so the clean-runner setup must install `cryptography>=42` in addition to Passlib. Both Windows and Linux clean-runner dependency steps now install it.
- After that fix, packaged smoke tests passed in both platform build jobs and both separate clean runners. CI run [48440231901](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48440231901) passed all 11/11 jobs; portable run [48440231820](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48440231820) passed all four required build/verification jobs. Release publication was skipped for this non-release commit.
- This verifies Python-led packaged encrypted-history unlock/lock continuity across restart. It does not make Python and Rust checkpoint schemas interchangeable, and does not complete the remaining cross-backend lifecycle/capability contract. Keep backend selection hidden until those gates are implemented and tested.
- Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (Python checkpoint restart verification)

- The packaged smoke test now creates a valid Python dictionary-session checkpoint against the uploaded wordlist and its exact file signature in the external per-user data directory.
- After restarting the packaged dashboard, the test calls `GET /api/v1/session/checkpoint` and verifies that the checkpoint is revalidated and exposed only as safe metadata. It then calls the idle-only `POST /api/v1/session/checkpoint/discard`, verifies the API reports success, confirms a subsequent inspection reports no checkpoint, and checks that the checkpoint file has been removed.
- The checkpoint inspect/discard scenario passed in both Windows and Linux portable build jobs and both separate clean-runner verifications. CI run [48441070425](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48441070425) passed all 11/11 jobs; portable run [48441070582](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48441070582) passed all four required build/verification jobs. Release publication was skipped for this non-release commit.
- This verifies Python checkpoint persistence, validation, and idle discard in packaged operation. It does not establish Python/Rust checkpoint portability: the two version-1 schemas and candidate-source models remain different. Next, define and test the shared lifecycle/capability contract without migrating or deleting existing checkpoints. Keep backend selection hidden until those gates are met.
- Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (Rust checkpoint snapshot ordering)

- Serialized durable async-job snapshot writes behind a persistence mutex. Each write now re-reads the latest in-memory job record after acquiring the persistence lock, so a delayed older snapshot cannot overwrite newer progress or a newer paused/cancelled/terminal state in SQLite.
- Added a regression test that deliberately supplies an older running snapshot while the live job is paused at a later candidate offset. The persisted row must retain the newer paused state and progress, and the checkpoint JSON must not contain any candidate values.
- CI run [48442590525](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48442590525) passed all 11/11 jobs: Rust Ubuntu/Windows, Python 3.9–3.13, Windows compatibility 3.9/3.13, Astro desktop/mobile browser tests, and source/wheel distribution builds.
- This closes the identified stale-snapshot overwrite race for live Rust jobs. It does not merge Python JSON and Rust SQLite checkpoint formats or enable cross-backend resume. Continue with the shared lifecycle-state/capability contract and packaged operation parity.
- Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (canonical Python cancellation status)

- Aligned the Python live-session status with the normalized Python job-list status and Rust job lifecycle: an explicit stop/abort is now reported as `cancelled`, while `interrupted` remains distinct for a persisted Rust job whose previous process-local worker no longer exists after restart.
- The Python checkpoint remains a separate resource. A cancelled, inactive session can still inspect, resume, or explicitly discard its validated saved checkpoint; cancellation does not silently delete recovery data.
- Updated both byte-identical backend-adapter copies to accept the canonical `cancelled` state and reject the internal raw `aborted` value at the API boundary. Added Python API, adapter, and desktop/mobile Playwright regression coverage for cancelled-state display and checkpoint recovery actions.
- CI run [48443518338](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48443518338) passed all 11/11 jobs. Portable run [48443518391](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48443518391) passed Windows/Linux build and clean-runner verification (4/4); release publication was skipped because no release tag/commit was requested.
- This closes the explicit-stop status mismatch; it does not close all backend lifecycle/capability or saved-data parity work. Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (versioned Rust checkpoint envelope)

- Rust `GET /api/v1/jobs/:id/checkpoint` now returns the explicit v1 envelope `{api_version: 1, backend: "rust", checkpoint: {...}}` instead of an unwrapped checkpoint payload. The legacy non-v1 endpoint is unchanged.
- Both shipped backend-adapter copies validate the API version and backend identity before accepting checkpoint metadata. Adapter and Rust route tests assert the envelope and reject wrong-version/wrong-backend responses; Astro desktop/mobile fixtures use the same contract.
- CI run [48444556808](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556808) passed all 11/11 jobs. Portable run [48444556922](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556922) passed Windows/Linux builds and clean-runner verification (4/4). CodeQL run [48444556866](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556866) passed all four language/workflow analyses.
- This hardens the v1 checkpoint-read boundary. Resume still requires the exact original ordered candidates and same Rust backend; it does not create cross-backend checkpoint portability. Rust remote hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (versioned Rust checkpoint resume)

- Rust `POST /api/v1/jobs/resume` now returns `api_version: 1` and `backend: "rust"` alongside the flattened job fields. The legacy non-versioned resume route remains unchanged.
- Both distributed backend-adapter copies validate the envelope version and ensure the returned backend matches the selected backend before accepting the resumed job. Adapter tests reject wrong-version and wrong-backend responses; Rust route tests assert the new envelope; Astro desktop/mobile resume fixtures use the same response contract.
- CI run [48446674651](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674651) passed all 11/11 jobs, including Python 3.9–3.13, Windows compatibility, Rust on Windows/Ubuntu, Astro browser tests, and source/wheel distributions. Portable run [48446674595](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674595) passed both Windows/Linux builds and both clean-runner verifications (4/4); release publication was correctly skipped because no release tag was created.
- CodeQL run [48446675296](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446675296) had passed Python, JavaScript/TypeScript, and Actions analysis; Rust analysis was still running at the time this note was written.
- This closes the missing API-version/backend identity check on the Rust checkpoint-resume response. It does not make checkpoints portable across backends: resume still requires the same Rust backend and the exact original ordered candidates. Remote Rust hosting remains **NOT READY** and loopback-only.


## Integration continuation — 2026-12-10 (versioned Rust checkpoint resume)

- Rust `POST /api/v1/jobs/resume` now returns a flattened v1 envelope with `api_version: 1` and `backend: "rust"` alongside the newly created job fields. The legacy non-versioned resume alias is unchanged.
- Both backend-adapter copies validate the envelope version and backend before normalizing the new job. Rust restart/resume tests, adapter tests (including wrong-version and wrong-backend rejection), and the Astro resume fixture cover the contract.
- CI run [48446674651](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674651) passed 11/11 jobs; portable run [48446674595](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674595) passed Windows/Linux build and clean-runner verification (4/4); CodeQL run [48446675296](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446675296) passed all four analysis jobs.
- The resume response is now explicitly tied to the same Rust backend as the checkpoint being consumed. It still requires the exact original ordered candidates and does not permit Python/Rust checkpoint conversion. Rust remote hosting remains **NOT READY** and loopback-only.


## v2.5.0 release scope

The requested feature workstreams are complete for the scoped Python-led release: the reference-table candidate formats, Rust salted/adaptive search and async mutation, Python/Rust history unlock and encrypted-audit interoperability, the Astro production dashboard UI, expanded frontend/accessibility coverage, and the Rust remote-hosting source/security review.

The UI migration means the Astro dashboard owns all major user-facing dashboard workspaces; Flask remains the local Python API/runtime and the legacy rendered page remains only as a source fallback. Python remains the default full-featured backend. Rust remains experimental and loopback-only. The Python and Rust checkpoint schemas are intentionally separate; resume is same-backend only, and the user-facing backend switch remains unavailable rather than promising unsupported cross-backend recovery.

The Python portable archive's smoke tests cover wordlist library continuity, audit-history continuity, encrypted-history unlock/lock, and Python checkpoint resume/discard across a full process restart. Rust lifecycle/checkpoint behavior is covered by the dedicated Rust integration suite on Windows and Ubuntu. This release does not claim that Rust is bundled into the Python portable archive or that Rust remote hosting is ready.


## v2.5.1 patch-release scope

- Completed the Rust v1 create-response envelope for single-target and hashlist asynchronous jobs. The API identifies version 1 and the Rust backend, and the shared adapter rejects wrong-version or wrong-backend payloads.
- Corrected the Rust hashlist route's declared response type and aligned Astro desktop/mobile fixtures with the actual envelope.
- The exact main commit 4310207e5d7fe11b6164acb0aaf4db4605f3f327 passed CI 11/11, portable verification 4/4, and CodeQL 4/4.
- Rust remains experimental and loopback-only; checkpoint portability remains same-backend only.


## Migration continuation — 2026-12-10 (wordlist sync and behavior inventory)

- The Astro-to-Flask behavior inventory now records the Flask routes, Astro action, backend contract, tests and disposition for each major user workflow. It remains in progress and lists release blockers explicitly; it does not mark untested behavior complete.
- PythonSession wordlist refresh now keeps the last good choices on API failure, reports the failure, ignores superseded responses and removes deleted IDs from all selectors. Saving a local list into the server library selects it in the Python session form; manual library refresh also refreshes the session choices.
- Audit Jobs now follows local list replacement and clears an unchanged imported candidate set when that list is removed, while preserving candidates the operator has edited manually. Desktop and mobile Playwright cases verify replacement and clearing.
- Saved-library revisions now refresh Rust Audit Jobs selectors as well as PythonSession; transient read errors preserve existing options and selected IDs. Desktop/mobile browser tests cover save, visibility in the Rust hashlist selector, failed refresh, recovery, deletion and stale-selection clearing.
- Verification: Astro production build succeeded; Playwright desktop/mobile suite passed 94/94 using a separately started Astro server; Python self-tests passed 780/780 with project extras; Flask/Astro packaging route tests passed 8/8 after staging Astro assets; backend-adapter tests passed 26/26. The repository-configured Playwright webServer teardown timed out in this Windows runner after assertions; a separately managed server allowed a clean exit and full suite result.
- Commit `f207675` passed GitHub CI, Windows/Linux portable builds and clean-runner verification, Rust tests on Linux and Windows, all five Python versions, desktop/mobile browser tests, and CodeQL for Actions, JavaScript/TypeScript, Python and Rust. The follow-on audit-form and shared-library sync in `dd14664` passed those same required checks. The newest refresh-state change is being verified separately.
- Remaining migration work includes distinct hashlist upload/validation UX, unverified Flask operational workflows and broader backend/security/accessibility review. Keep the final release blocked until these are resolved or explicitly dispositioned with evidence.


## Migration continuation — 2026-12-10 (local Python wordlist flow)

- An imported local list now appears in PythonSession immediately. Starting a single-target Python audit first persists that list to the selected backend, then starts the session with the returned server ID; save errors stop the start and are surfaced in the form.
- Saving a list from Wordlists or at Python audit start updates the parent current-list state with the server ID, so PythonSession no longer treats a saved list as an unsaved local import or overwrites a manually changed choice; the duplicate save action is removed from the current item.
- Playwright verifies upload-before-session request order, payload content, active Python selection, and the saved list appearing in the library. It also checks manual selection remains usable after local import.
- Verification: Astro production build succeeded. Full desktop and mobile Playwright suite passed 96/96 using the configured Chrome executable and Astro web server; targeted Python wordlist tests passed 4/4. The first run with the repository's default browser/runner setup did not exit cleanly in this Windows environment; the passing rerun used a temporary local browser config that will not be committed.
- CI and portable workflows for remote main commit `7760616f4f7f5db90338708577fdfdbfdd4d97c6` passed. This change is being prepared for its own main milestone; Python/Rust/security and clean-runner workflows will be recorded after its push.
- The completed local Python hashlist candidate and wordlist response-order work is recorded in the next continuation entry. Remaining blockers include hashlist-specific upload and validation UX, full Flask workflow audit/disposition, and comprehensive backend/security/accessibility review. Do not publish a release while these remain unresolved.


## Migration continuation — 2026-12-10 (Python hashlist candidates and refresh ordering)

- PythonSession now offers the currently imported unsaved list as a candidate source in hashlist mode. Starting the audit persists that list to the selected backend, then starts the hashlist session with the returned candidate-list ID; a failed save prevents session start.
- Added a regression proving that an older delayed Python wordlist response cannot overwrite a more recent import/save selection. Updated the parity matrix to mark local Python hashlist candidates and out-of-order refresh handling as covered.
- Verification: Astro production build succeeded; full Playwright desktop/mobile suite passed 100/100 using the configured Chrome executable and separately managed Astro dev server; focused local-hashlist and response-order tests passed 4/4 across both device projects. Earlier same-tree Python, adapter, packaging and cross-platform checks remain documented above; this milestone still requires its own CI, portable build, and CodeQL runs after push.
- Remaining release blockers: dedicated hashlist upload/preview/validation and full malformed/mixed-format/end-to-end parsing parity; exhaustive Flask route disposition; broader backend error, recovery, security and accessibility coverage. Keep the release blocked until resolved or explicitly dispositioned with evidence.


## Integration continuation — 2026-12-11 (hashlist malformed-row guard)

- Added an Astro desktop/mobile browser regression that imports a target file containing an empty algorithm digest, an empty algorithm prefix, and whitespace inside a digest. The preview must report all three malformed rows, disable the save action, and send no upload request.
- Commit `2991fc05e7203df7c74e9e22ccfca756469872bf` is directly on `main`. Its CI, portable, and CodeQL workflows are pending; the test remains unverified until all required checks complete successfully.


## Integration continuation — 2026-12-11 (Hashlist import failure and empty-input coverage)

- Extended Astro desktop/mobile browser coverage for empty files and comment-only files: neither can be saved to the backend library.
- Added a save-retry regression: a temporary backend storage failure must preserve the inspected preview and allow a successful retry without re-importing the file.
- Added Python and Rust audit-start error regressions: backend validation errors remain visible, selected saved inputs are retained, and the UI does not show a success notice or fabricate a started session/job.
- The first CI attempt found a test-only assertion mistake: the negative assertion targeted a role=status element that is intentionally absent on an error path. The API error alert was already visible. Commit 24f3f84b270ce871df3b0d5bb29db44c24cb0d86 corrected the assertion to check that success-message is absent.
- Final verification for 24f3f84: CI run [48716819568](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48716819568) passed all 11 jobs, including 136 desktop/mobile browser tests, Python 3.9–3.13, Rust Windows/Ubuntu, and source/wheel distribution builds. Portable run [48716819514](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48716819514) passed Windows/Linux builds and clean-runner verification (4/4); release publication was skipped.
- The malformed-row, empty-input, save-retry, and backend-error browser cases are now verified. Remaining release blockers include live Python/Rust backend-process integration for hashlist flows, broader mixed/salted/adaptive validation and limit cases, restart recovery, exhaustive Flask route disposition, and broader backend/security/accessibility review. Do not publish a new release while these remain unresolved.
- The CodeQL baseline on source commit 782949f passed all four analyses. Commits after that baseline in this hashlist continuation changed browser tests and documentation only; rerun CodeQL when the next source-code change is made.


## Integration continuation — 2026-12-11 (Python and Rust hashlist API validation)

- Extended the Python Flask test-client coverage to verify that malformed mixed-format digests are rejected without replacing a completed session, adaptive hashlist targets are rejected, and a single-format salted hashlist successfully completes and records its match.
- Extended the Rust Axum route test to submit a malformed saved hashlist and confirm that no Job is created, then submit 129 distinct salted targets and confirm that the API rejects the request at the 128-target cap without creating a Job.
- The first Python run exposed a fixture-cleanup oversight: the three new saved files were not deleted before the existing wordlist-library cleanup assertion. Commit 7a974d8 added cleanup for those fixtures. The product routes behaved as expected; the test suite then passed.
- Verification for commit 7a974d8: CI run [48717898306](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48717898306) passed all 11 jobs. Python self-tests: 784 passed, 0 failed (Python 3.9–3.13). Astro browser suite: 136 passed on desktop/mobile. Rust: Ubuntu library/server suites 42/77 passed; Windows library/server suites 42/76 passed. Source and wheel distributions built successfully.
- Latest portable build and clean-runner verification remains [48716819514](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48716819514) (Windows/Linux builds and both clean-runner checks passed). Commits after that run changed tests and documentation only; no release publication was requested or performed.
- Remaining hashlist release blockers: live long-running Python/Rust backend-process integration, broader mixed/salted/adaptive combinations, candidate-limit behavior across all supported formats, and restart/recovery edge cases. Keep the release blocked until these are covered or explicitly dispositioned with evidence.


## Integration continuation — 2026-12-12 (live Python and Rust workflows)

- `33bc171` and `882948f` fixed latest-wins wordlist-library refresh handling and strengthened the out-of-order response regression test.
- `e71a496` made the Python brute-force estimate call Flask's existing `POST /estimate` through the shared adapter, validate algorithm counts and warning metadata, and ignore stale responses. `cf14813` synchronized the shipped Astro adapter copy and supplied stable Python session/checkpoint API fixtures to the mocked browser suite.
- `8af469b` added a dedicated Playwright live-backend configuration and a CI job that starts Flask and Rust Axum on loopback with isolated data directories. `80e5010` corrected the workflow's data-directory environment configuration; `e5a730e` excluded live specs from the mocked browser suite so the two test modes remain separate.
- Live integration verification: **2 passed**. Python imported and saved a real wordlist, selected its server ID in Python Session, and completed a real single-target audit with a known SHA-256 match. Rust saved a wordlist, verified the library refresh, used the imported candidates in Audit Jobs, and completed a real Axum-backed asynchronous job with the same known match. The Python live test also verifies the real backend estimate for a bounded charset/length configuration.
- Final verification for `e5a730e`: CI [48898034525](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48898034525) passed all jobs. Astro/Playwright: **140 passed**. Python self-tests: **788 passed, 0 failed** on each Python 3.9–3.13 matrix job. Node adapter tests: **27 passed, 0 failed**. Rust: Linux **77 passed**, Windows **76 passed**. Live backend tests: **2 passed**. Source/wheel distributions built and contained the complete Astro application.
- Portable Windows/Linux builds and clean-runner verification passed in [48898034522](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48898034522). CodeQL passed for Python, Rust, JavaScript/TypeScript and Actions in [48898033249](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48898033249).
- The final GitHub Release remains blocked. Live multi-target/hashlist, checkpoint restart/recovery, history unlock/export, identify/digest, mutation, benchmark and exhaustive capability/error workflows still require implementation or live verification. Keep Rust remote hosting disabled and preserve the legacy Flask fallback.


## Integration continuation — 2026-12-12 (History, live operations and CI verification)

- Fixed the Python v1 History response contract: SQLite's integer-backed `found` column is serialized as a JSON boolean, and the optional `plaintext` field is omitted unless a decrypted string is available. Added API assertions for both normal and non-retained audit rows.
- Updated the live Playwright backend processes to inherit the isolated CI-only encryption passphrase. Expanded the real Python/Rust browser test helper to verify unlock, explicit reveal, JSON/CSV exports, relock and clear-history on both backends.
- Added real-process Mutation and bounded synthetic Benchmark tests for Python and Rust. The benchmark result must report `audit_saved: false`; tests verify known candidate expansion and a positive SHA-256 throughput measurement.
- Added per-test Playwright route cleanup to drain outstanding backend requests before page teardown. This fixed the remaining `route.fetch: Test ended` failure without weakening assertions.
- Final verified source commit: `342a0cdf079b0bbde766b3a5745600fc53f43544` directly on `main`.
- Full CI [48917246814](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48917246814) completed **12/12 jobs successfully**. Python tests: **791 passed, 0 failed** on each Python 3.9–3.13 job. Astro desktop/mobile Playwright: **140 passed**. Real Python/Rust backend browser tests: **8 passed**. Rust: Ubuntu **42 + 77 passed**, Windows **42 + 76 passed**. Source/wheel distributions built successfully.
- Portable Windows/Linux build and both clean-runner smoke tests passed in [48917246875](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48917246875). CodeQL's four language/workflow analyses passed in [48917245051](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48917245051).
- The current published release remains `v2.5.3`. No new release was published during this test/development continuation.
- Updated release gate status: Python and Rust second-process restart/resume now pass dedicated portable/live tests. The History-clear guard now has live evidence on both backends for paused work (409 while active; successful clear afterward), and empty-after-clear refresh/JSON/CSV outputs are verified. Remaining gates include changed/missing checkpoint inputs, invalid checkpoint metadata, cancellation/discard-conflict recovery, broader mixed/salted/adaptive and format/limit live matrices, the race where a job starts between UI eligibility and the clear POST, exhaustive History filter/backend-error/expiry cases, exhaustive Flask/Astro route disposition, settings/reconnect and accessibility review. Rust remote hosting stays disabled and loopback-only. After closing these gates, synchronize version/changelog/release docs, rerun all required workflows on the release commit, and publish the verified assets.


## Integration continuation — 2026-12-12 (portable checkpoint restart and full cross-platform verification)

- Fixed the packaged Python restart smoke fixture so the checkpoint references a trusted upload-root wordlist containing the known candidate, rather than the separate saved-library fixture. Kept the original seed snapshot separate from the API status response, required successful HTTP status for checkpoint discard checks, and asserted the resumed audit row is persisted without plaintext.
- Extended the persistence assertion to distinguish the CLI audit row from the restart-resumed dashboard row and the encrypted audit row. The smoke test now checks the resumed record's success state, dictionary method, redacted plaintext field and actual wordlist-file identity.
- Made the wordlist path assertion portable across Windows path canonicalization by using `os.path.samefile` rather than raw string equality. The three commits are `799e5218671484c29fcc2ad4decdf353a8ca8d8d`, `e0bd01bb04900c18d94707c17908fd2f309341e1`, and `66180b86936a0d2fe698eed65a8f890f92cfacb6`, all directly on `main`.
- The final code/test verification at `66180b8` passed CI [48919408680](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48919408680): Python **791/791** on each of five supported matrix versions, Astro **140/140**, live Python/Rust **9/9**, Rust Ubuntu **42 + 77**, Rust Windows **42 + 76**, and source/wheel distribution builds.
- Portable verification [48919408700](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48919408700) passed Windows and Linux builds (**17/17** steps each) and clean-runner verification (**10/10** steps each). The Python process-restart checkpoint smoke and redacted audit-persistence checks passed on both packaged platforms. The Rust live process-restart test verified recovery and resume against a second Axum process.
- Updated the parity evidence: Python and Rust process restart are no longer listed as entirely unverified. Changed/missing candidate inputs, malformed checkpoint metadata, discard conflicts, broader cancellation/error states and the remaining hash-format/limit matrices are still release blockers.
- No new release was published; the existing `v2.5.3` remains the latest published version. Windows/Linux outputs from the portable workflow are build artifacts, not published Release assets.
- Follow-up CI hardening in the same continuation adds explicit Rust formatting and Clippy steps to the Windows and Ubuntu Rust jobs. Their result is tracked by the CI run for the documentation/workflow update commit below; do not treat the earlier `66180b8` run as evidence for those newly added checks.


## Integration continuation — 2026-12-12 (salted digest live parity and quality-gate verification)

- Added real-browser salted digest checks to `frontend/tests/live/live-backend.spec.ts`. Both Python Flask and Rust Axum flows now calculate `sha256_pass_salt` and `sha256_salt_pass`; test expectations are independently derived using Node SHA-256 for `password + salt` and `salt + password`.
- The same tests assert the Astro salt input is visible only for salted formats, displays the correct prepend/append hint, disables calculation while salt is empty, and accepts a valid salt. Direct HTTP checks verify both backends reject empty salt, a 1,025-byte salt, and salt attached to raw `sha256` with HTTP 400 and a versioned error envelope.
- CI [48921426097](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48921426097) passed all jobs on `92e5064a9b688c8549fdcff88ac4aba0b57edf58`: live browser suite **9/9**, Python self-tests **791/791** on each Python 3.9–3.13 matrix job, Astro desktop/mobile suite, Rust `cargo fmt --all -- --check`, `cargo clippy --all-targets`, and `cargo test --all-targets` on Ubuntu and Windows, shared SQLite interoperability on Ubuntu, and source/wheel distribution builds.
- Portable workflow [48921426113](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48921426113) passed Windows and Linux portable builds (**17/17** each) and clean-runner validation (**10/10** each). CodeQL [48921425661](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48921425661) passed for the same commit.
- Remaining salt-related parity work: extend live known-answer vectors beyond the two SHA-256 position formats into every advertised salted format and cover session/hashlist/brute-force salt controls, plus algorithm/resource-boundary cases. This commit validates raw and two salted SHA-256 digest formats only; do not mark the entire salt workflow complete.
- The published release remains `v2.5.3`. The portable workflow did not publish a new GitHub Release because this was not a release-prefixed commit. No version/changelog bump or Release publication has been performed.

## Integration continuation — 2026-12-12 (structured hash identification and explicit backend capability parity)

- Extended Python `/api/v1/identify` beyond raw hexadecimal digests by reusing `identifier.analyze_hash()` for high-confidence structural signatures and mapping recognized names to the backend's canonical format catalog IDs. Raw-hex candidate ordering remains unchanged; unrecognized or malformed non-hex signatures still return HTTP 400.
- Covered yescrypt, Apache APR1, SCRAM-SHA-256, MS Cache 2/DCC2, MySQL 4.1+, NTLM hashcat form, LM, bcrypt, NetNTLM/encoded identifiers, PBKDF2 variants and overlapping Joomla/NTLM hash-pair patterns through Python self-tests. Generic PBKDF2 MCF returns three candidates with `ambiguous: true`. A `32-hex:32-hex` value is intentionally returned as both Joomla salted-MD5 and NTLM hash-pair candidates because its structure alone cannot distinguish the two.
- Updated Astro's identify input placeholder according to the selected backend. Python prompts for a digest or recognized encoded hash; Rust prompts for hexadecimal only. Rust `/api/v1/identify` remains raw-hex-only and rejects structured encoded hashes with a versioned HTTP 400, matching its actual current implementation.
- Added live browser verification for Python's structured candidate results, ambiguous output, the `Identification only` versus `Candidate search supported` badges, malformed signature rejection and Rust's raw-hex-only behavior. Live integration ran **11/11 tests**.
- Final verification on source/test commit `03f4d4eb5828ccf1a43d16dccfa36d3dbad447fa`: CI [48923090408](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48923090408) passed **12/12 jobs**; Python self-tests **802/802** on each supported Python 3.9–3.13 version; Astro desktop/mobile passed; Rust `cargo fmt --all -- --check`, `cargo clippy --all-targets` and `cargo test --all-targets` passed on Windows and Ubuntu; source/wheel distribution builds passed.
- Portable verification [48923090355](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48923090355) passed Windows/Linux portable builds (**17/17** each) and clean-runner checks (**10/10** each). CodeQL [48923089823](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48923089823) passed on the same source commit.
- Identification parity remains `Partial`: Python's tested structured signatures are live-verified, but the complete structural-marker inventory and more raw digest collision/boundary vectors are not yet exhaustively covered. Rust's lack of encoded/structured identify is intentional and explicitly described, not silently counted as full parity.
- The published release remains `v2.5.3`. No new version, changelog bump or GitHub Release publication was performed. Portable outputs remain workflow artifacts until the release gates close.


## Integration continuation — 2026-12-12 (paused-job History clear guard and empty exports)

- Added a real-process live check that pauses an active Python brute-force session, attempts `POST /api/v1/history/clear`, expects HTTP 409, resumes/stops the session, and then allows History to be cleared.
- Added the matching Rust Axum check: create a bounded SHA-512 job, pause it, verify the clear endpoint returns HTTP 409, cancel the job, then allow the subsequent clear. The Rust fixture uses the API's 250,000-candidate ceiling and 64 MiB request-data budget; the earlier bcrypt fixture was removed because it entered a failed state before it could exercise the pause guard.
- The active-guard regression also corrected the Rust job-create response handling: the versioned create endpoint returns the job ID at the response top level, not under a nested `job` property.
- Extended both live History flows to verify post-clear refresh returns an empty `history`, JSON export has `count: 0` and an empty array, and CSV contains only its UTF-8 header row without the previously stored target hash or recovered plaintext.
- Verification on source/test commit `d60bad31c37a0af1845173af25ab2f1f392a0bb5`: CI [48927889560](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48927889560) passed **12/12 jobs**. Python self-tests were **802/802** on each supported Python 3.9–3.13 job; Astro desktop/mobile **12/12**; live Python/Rust browser suite **11/11**; Rust formatting, Clippy and tests passed on Windows and Ubuntu; source/wheel builds succeeded.
- Portable verification [48927889549](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48927889549) passed Windows and Linux builds (**17/17** each) and both clean-runner checks (**10/10** each). CodeQL [48927889581](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48927889581) passed.
- The published GitHub Release remains `v2.5.3`. No version/changelog bump or Release publication has been performed; Windows/Linux archives from this run are workflow artifacts only.
- Remaining History work is narrower but not closed: concurrent-start timing between UI eligibility and clear submission; full filter combinations/limits; backend-error and unlock-expiry/re-lock cases. The overall Flask-to-Astro matrix still contains partial workflows, so release publication remains blocked until the remaining parity/security gates are closed or explicitly dispositioned with evidence.


## Integration continuation — 2026-12-12 (live History filter parity and stable Python session tests)

- Added a live end-to-end History query shared by Python Flask and Rust Axum: SHA-256 algorithm, case-insensitive `RECOVERED` status, target-hash substring, inclusive UTC day bounds derived from the audit timestamp, and `limit=1`. The test verifies the exact target row, found flag, default plaintext redaction, failed-only empty results, all-time stats unchanged by filters, and JSON export using the same filter values.
- Added nine direct invalid-input checks against each live backend: unsupported algorithm, unknown status, 129-character search, impossible date, reversed date range, history limits 0/101, and export limits 0/1001. Every request must return HTTP 400.
- The first Windows Python 3.13 run exposed a separate test-harness timing race in three existing trusted-wordlist/session checks: a worker could remain in `running` beyond a fixed three-second wait, causing the next hashlist test to receive a secondary 409. Replaced those fixed waits with terminal-state polling up to 15 seconds and stop/cleanup on timeout, so one delayed worker cannot contaminate the next assertion.
- Final CI on commit `d9e2352a326a1b0f68f5500c5ce9a323285cb3b6`: [48929540870](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48929540870) passed **12/12 jobs**. Python self-tests were **802/802** on each supported Python 3.9–3.13 job; Astro desktop/mobile **12/12**; live Python/Rust browser suite **11/11**; Rust formatting, Clippy and tests passed on Windows and Ubuntu; source/wheel distribution builds passed.
- CodeQL [48929540181](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48929540181) passed on the same commit. Portable Windows/Linux build and clean-runner verification [48928915096](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48928915096) passed; it is on ancestor `48b5fb5` and the only subsequent source-tree change is the test harness polling helper in `tests/run_tests.py`.
- History filter parity remains `Partial`: the combined main path, all-time stats, matching export, and nine common invalid-input boundaries are now live-verified. Broader multi-row pagination, additional combinations, backend storage outages, and encrypted unlock expiry/re-lock remain open.
- The overall Flask-to-Astro matrix still contains partial workflows, including hashlist mixed/salted/adaptive combinations, full session failure/cancellation races, checkpoint mismatch/invalid-metadata recovery, remaining format vectors, settings/reconnect, and exhaustive route/error/accessibility disposition.
- The published GitHub Release remains `v2.5.3`. No version/changelog bump or Release publication has been performed; release publication remains blocked until the remaining parity/security gates are closed or explicitly dispositioned.

## Integration continuation — 2026-12-12 (all salted digest vectors and Rust async salt-placement jobs)

- Fixed the Python Astro single-target session bridge so `/api/v1/session/start` validates `salt_pos` (`append` or `prepend`) and forwards the selected value to the existing Python search worker instead of hard-coding append. Live/self-test coverage verifies appended and prepended dictionary salt plus prepended brute-force salt; invalid positions return HTTP 400. The API contract retains append as the documented default.
- Expanded Astro live digest calculations from SHA-256-only salt coverage to all eight explicit salted formats: MD5, SHA-1, SHA-256 and SHA-512, each tested with both password+salt and salt+password. Expected values are fixed shared known-answer vectors from `test-vectors/hash-digests.json`; real Flask and Axum processes returned the expected digests.
- Added real Astro-to-Axum single-target async job coverage for `sha256_pass_salt` and `sha256_salt_pass`. The tests verify the posted algorithm, separate salt, ordered candidates, HTTP success, completed job state and a real match. This closes the previous live-test gap between digest calculation and Rust salted candidate search for these two representative placements; the broader salted format, brute-force and hashlist matrices remain open.
- Hardened Rust checkpoint durability: checkpoint reads flush the latest in-memory job snapshot through the serialized persistence path and return the committed SQLite snapshot. The live full-process restart test verifies that the checkpoint survives termination of the first server, remains readable from the second server, and resumes to a verified match.
- Final verification on `93897639670049aad86750c2036719ea5039f9d6`: CI [48934382429](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48934382429) passed **12/12 jobs**. Python self-tests passed **806/806** on each Python 3.9–3.13 matrix job; Astro desktop/mobile Playwright passed **140 tests**; live Python/Rust browser integration passed **13/13 tests**; Rust formatting, Clippy and crate tests passed on Windows and Ubuntu; shared SQLite interoperability and source/wheel distribution builds passed.
- Portable workflow [48934382439](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48934382439) passed Windows and Linux builds and both clean-runner verifications (**4/4 jobs**). CodeQL [48934381422](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48934381422) passed **4/4 analyzers**: Python, JavaScript/TypeScript, Actions and Rust.
- The user-facing parity matrix remains **7 Verified / 23 Partial / 1 other** across 31 workflow rows. This milestone improves the salted digest and representative search evidence but does not close salted hashlist coverage, complete format/resource/error matrices, broader cancellation/recovery cases, full route-by-route disposition, settings/reconnect behavior or manual accessibility review.
- The published Release remains `v2.5.3`. No version or changelog release bump and no GitHub Release publication were performed; this was a verification commit, and portable outputs are workflow artifacts only. Final publication remains blocked until the remaining parity/security acceptance gates are closed or explicitly dispositioned with evidence.



## Integration continuation — 2026-12-12 (salted hashlist process-restart recovery and stable export tests)

- Added real Astro-to-Flask salted hashlist coverage: a saved SHA-256 target is searched using `sha256_salt_pass` and a separately supplied prepend salt against a real saved candidate wordlist; the session completes and reports one matched target.
- Added real Astro-to-Axum mixed salted hashlist coverage: one saved target list contains both `sha256_pass_salt` and `sha256_salt_pass`; one Rust async hashlist job searches the same saved candidates and recovers both targets.
- Added a second-process Rust recovery test for a mixed hashlist containing both salted SHA-256 placements and bcrypt. The test pauses the live job, reads its durable checkpoint, terminates the first Axum process, starts a second process against the same data directory, verifies the persisted job is interrupted and its checkpoint is identical, rejects duplicate target metadata and an unsupported checkpoint version without mutating the saved snapshot, then resumes the valid checkpoint and recovers all three targets.
- Stabilized the live History export test by consuming and asserting the JSON download event before waiting for the CSV download, both for populated History and for the empty-after-clear case. This corrects a Playwright event race; the product's JSON/CSV export implementation was not changed.
- Final verification on `cc6cef228d5f3fd3dc27984b1e2a2a6a98488922`: CI [48937333662](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48937333662) passed **12/12 jobs**, including the Python 3.9–3.13 matrix, Astro desktop/mobile, Rust Windows/Ubuntu, live Python/Rust integration (**16/16**), SQLite interoperability and source/wheel distributions. Portable [48937333679](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48937333679) passed Windows/Linux builds and both clean-runner checks (**4/4 jobs**). CodeQL [48937333488](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48937333488) passed **4/4 analyzers**.
- The parity inventory remains **7 Verified / 23 Partial / 1 other** across 31 workflow rows. The new tests close important representative salted hashlist and restart-recovery gaps but do not complete exhaustive mixed/adaptive format matrices, resource boundaries, every candidate/checkpoint rejection case, all lifecycle races, settings/reconnect behavior, complete backend-error coverage or manual accessibility review.
- The published GitHub Release remains **v2.5.3**. No release version/changelog bump or Release publication has been performed; portable outputs are workflow artifacts only. Release publication remains blocked until the remaining parity/security acceptance gates are closed or explicitly dispositioned with evidence.


## Integration continuation — 2026-12-13 (Rust paused-checkpoint durability barrier)

- Fixed the paused-job checkpoint race in the Rust async worker/API contract. Each candidate verification is now explicitly tracked as in flight; a checkpoint read for a paused job waits for that candidate boundary, persists the latest authoritative record, and returns the committed SQLite snapshot. This makes the successful response a usable process-restart boundary rather than a potentially stale read.
- Replaced the process-restart test's fixed 900 ms delay with the checkpoint endpoint's deterministic synchronization contract. The live test then terminates and restarts the Axum process against the same data directory, asserts the checkpoint is unchanged, and validates recovery/resume.
- CI [49072686951](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49072686951) passed **12/12 jobs**: Python self-tests **826/826** on Python 3.9–3.13; Astro desktop/mobile **146/146**; live Python/Rust integration **36/36**; Rust Ubuntu **44 + 80** and Windows **44 + 79**; rustfmt, Clippy, Windows compatibility, SQLite interoperability, and source/wheel distributions passed.
- Portable workflow [49072686975](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49072686975) passed Windows x64 and Linux x86_64 builds plus both clean-runner smoke checks. Release publication was correctly skipped because no versioned release commit was made.
- This closes one checkpoint durability race only. Full Astro/Flask workflow parity remains in progress; the parity matrix still contains partial workflows, and Rust remote hosting remains **NOT READY** and loopback-only. Latest published release remains **v2.5.3**.


## Integration continuation — 2026-12-14 (mixed-format hashlists, estimate/salt boundaries, History failures and parity disposition)

- Added a real Python mixed-format Hashlist audit through Astro using MD5, SHA-256 and SHA-512 targets plus one unmatched target; the live workflow recovered 3 of 4 targets.
- Added real Python brute-force estimate checks for candidate-budget acceptance/rejection and invalid candidate length; added Astro auto-fit checks that reject adaptive/LM formats and budgets too small to fit even the shortest candidate length.
- Expanded the real Python salted Hashlist workflow to run both prepend-salt and append-salt sessions through Astro. Both placements passed in the live integration suite.
- Added versioned Python History and JSON Export failure-path tests. Database construction/query failures return sanitized HTTP 503 responses, internal exception details are not exposed, and failed query connections are closed.
- Added real Astro UI checkpoint discard coverage after cancelling a Python Hashlist session. Existing tests also verify conflict while paused and sanitized storage-failure responses.
- Final verification on `64a93979dd4a2c3b0f79e0e7d7e72f24c6ed8e14`: CI [49214772044](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49214772044) passed **12/12 jobs**. Python self-tests passed **840/840** on each Python 3.9–3.13 job; Astro desktop/mobile passed **152/152**; live Python/Rust browser integration passed **40/40**; Rust formatting, Clippy and crate tests passed on Windows and Ubuntu; source/wheel distributions built successfully.
- CodeQL [49214771370](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49214771370) passed **4/4 analyzers**. Portable workflow [49214772072](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49214772072) passed Windows x64/Linux x86_64 builds and both clean-runner verifications (**4/4 jobs**); Release publication was skipped.
- The 31-row behavior matrix now stands at **23 Verified / 7 Partial / 1 no-migration-required**. Four rows were dispositioned with explicit evidence/design contracts: cross-workspace wordlist save/replace/delete, History unlock with best-effort page-exit lock and authoritative 15-minute server TTL, Python/Rust Clear History concurrency serialization, and intentionally external runtime security configuration with Rust loopback-only hosting.
- The remaining 7 Partial rows still cover desktop/tablet visual comparison, backend reconnect/capability combinations, Rust encoded identification boundary, broader single-target and Hashlist failure matrices, remaining session/job/checkpoint concurrency and recovery paths, broader brute-force/salt boundaries, History/Export filter and Rust storage-error matrices, release version synchronization, and complete route-by-route failure/recovery review.
- The published GitHub Release remains **v2.5.3**. No version bump or Release publication has been performed; final publication remains blocked until the remaining 7 Partial rows are closed or explicitly accepted with evidence.


## Integration continuation — 2026-12-14 (Rust checkpoint discard)

- Added a capability-gated Rust job checkpoint-discard endpoint and Astro Audit Jobs confirmation action. Active jobs and terminal states awaiting durable persistence return HTTP 409; successful discard removes only the Rust job snapshot/idempotency metadata and retains the independent Audit History row. Python explicitly advertises this Rust-only capability as unavailable.
- Live Rust process-restart coverage verifies paused-job discard conflict, successful discard after resume/completion, missing checkpoint/job after deletion, retained Audit History, and idempotent repeated deletion. CI [49379009944](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49379009944) passed all jobs on `b8dcd35367e25cd1b8c8a66a29ac0c71db577651`, including 41 live browser tests; CodeQL [49379008165](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49379008165) passed all four analyzers.
- The latest concurrency/capability/export batch adds independent adapter capability gates, concurrent Python Stop and Rust Cancel coverage, and visible bounded-export disclosure; its CI verification is pending. The last fully verified commit remains `b71c0d6` until this batch passes.


## Integration continuation — 2026-12-15 (Python Jobs API lifecycle and v2.5.7 publication)

- Exposed the current Python worker through the versioned Jobs API with stable IDs, safe list/detail snapshots, create, pause, resume, cancel, checkpoint inspection, and ID-bound checkpoint discard. The Python execution model remains one current worker per process; completed records remain in Audit History.
- Bound Python lifecycle ID checks inside the worker lock and switched public job/session snapshots to an explicit safe-field allowlist. Checkpoint inputs remain server-owned; target hashes, salts, candidate contents, filesystem paths, mutation rules, and recovered plaintext are not returned.
- Routed Astro Python Live Session through the Jobs API, retained a compatibility bridge for older list-only Python servers, separated status polling from checkpoint validation, and made checkpoint validation failures visible with a guarded discard action.
- Fixed the last desktop/mobile Playwright failures: declared the saved-wordlist test payload capture and selected the success message specifically instead of a non-unique generic status role.
- Final release CI on `91ba034af24fc2dc5204dd9c02f01d4b5b66af57` passed **12/12 jobs**, including Python 3.9–3.13 (**859 self-tests per version**), Astro desktop/mobile (**162/162**), live Python/Rust integration (**43/43**), Rust Windows/Ubuntu, SQLite interoperability, and source/wheel builds.
- Portable release workflow passed **5/5 jobs**, including both clean-runner archive checks and the published GitHub Release `v2.5.7` with binaries, SHA-256 manifest, and build provenance.
