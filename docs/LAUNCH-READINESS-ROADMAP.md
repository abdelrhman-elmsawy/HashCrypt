# HashCrypt launch readiness roadmap

Last reviewed: 2026-12-07
Base: `main` at `d26e25427fc731d4fd3d403bd16e651846f6540a`
Reference: https://github.com/xismail606/Hash-Cracker

## Current verified status

- Latest target CI run on `main`: green (2026-12-07), including Python 3.9–3.13, Windows compatibility, Rust tests on Ubuntu and Windows, Python/Rust SQLite interoperability, Astro build and browser tests, and release distribution build.
- Earlier Rust CI failure was in `rust/src/server.rs` where `JoinHandle::join()` was called inside `.filter()`, attempting to move a handle through a shared reference. Later commits fixed the issue; latest full CI run passes.
- Open PR #6 updates `lucide-react` in `frontend/package.json` but does not update `frontend/package-lock.json`; mergeability currently reports false. Do not merge until lockfile is regenerated and CI passes.
- HashCrypt already has an Astro/React/Tailwind frontend with reusable dashboard components and Playwright browser tests. Remaining UI task is parity/coverage and polish, not starting migration from scratch.
- Python remains the feature-complete/default product. Rust is incremental and should not become a user-selectable backend until behavior and storage semantics match.

## Remaining work, prioritized

### P0 — release blockers
- [ ] Regenerate and commit npm lockfile for PR #6; verify icon package compatibility and run frontend CI; merge only when GitHub reports mergeable and all checks pass.
- [ ] Expand shared Python/Rust known-answer vectors and parity assertions for LM, bcrypt, SHA-512crypt and PHPass across hash/verify/identify/catalog paths.
- [ ] Expand Rust job lifecycle crash-boundary and restart-recovery integration tests, including concurrent pause/resume/cancel requests, stale checkpoints, final audit idempotency, and interrupted persistence.
- [ ] Normalize /api/v1 response/error shapes and capability negotiation between Flask and Axum; add contract tests against both servers.
- [ ] Validate setup/serve/uninstall and portable release artifacts on Windows and Linux, including clean-machine install, execution, data retention, and upgrade paths.
- [ ] Perform final security review: authentication/token lifecycle, host/origin/CSRF rules, upload limits, candidate budgets, plaintext retention/encryption, SQLite permissions, and default loopback-only exposure.

### P1 — feature parity
- [ ] Port and validate the reference's remaining hash formats in Python and Rust where appropriate: Unix crypt variants, BSDi, PBKDF2 family, Argon2 variants, scrypt, yescrypt, WPA-PMK/PMKID, Windows DCC2/LM, SQLite3, Cisco type 7/8/9, NetNTLM, Kerberos formats, Django/Drupal/Joomla/ASP.NET variants.
- [ ] Distinguish identify-only, verify-capable, and candidate-search-capable formats in the server-authoritative catalog. Never claim a format is searchable merely because it is recognized.
- [ ] Close Python/Rust parity gaps for salted/adaptive hashlist handling, mutation rules in asynchronous jobs and API, progress/ETA/benchmark, audit filters/stats/CSV/JSON edge cases, and encrypted plaintext unlock/session behavior.
- [ ] Expand frontend end-to-end coverage for major dashboard flows, accessibility, responsive behavior, theme persistence, validation/error paths, upload constraints, and backend adapter fallbacks.

### P2 — release quality
- [ ] Add reproducible release notes/changelog and version consistency checks across pyproject, Cargo, frontend, README and artifacts.
- [ ] Add provenance/checksum generation and verify release artifacts from GitHub Releases.
- [ ] Document supported OS/architectures, offline/local-only behavior, limitations, and safe authorized-use workflows.
- [ ] Keep remote Rust hosting disabled until independently reviewed TLS/reverse-proxy and token rotation design is implemented.

## Release gates

Do not declare final launch until all P0 items are checked, CI is green on the release commit, Windows/Linux artifacts are installed and smoke-tested on clean environments, and release notes match the actual tested capabilities. Keep Python usable as the default during Rust parity work.

## Time estimate

The current evidence supports a staged estimate, not an exact calendar promise:
- Narrow pre-release hardening and a first stable Python-led release: several focused engineering days, assuming no new blocker is found.
- Full 43-format Python/Rust parity and comprehensive UI/API parity: a larger multi-week effort depending on compatibility findings and test coverage.
