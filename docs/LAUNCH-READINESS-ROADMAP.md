# HashCrypt launch readiness roadmap

Last reviewed: 2026-12-08
Base: `main` at `44c3e5772552a87c64b98e7463668f8d14f599b7` (Rust rollback test CI green)
Reference: https://github.com/xismail606/Hash-Cracker

## Current verified status

- Latest completed CI on `main` before the current validation-workflow changes: green for commit `34511424346f3be948779c19c98981b5d54894bc` (2026-12-08), including Python 3.9–3.13, Windows compatibility, Rust tests on Ubuntu and Windows, Astro build/browser tests, and release distribution build. The follow-up CI run for clean-runner workflow changes passed on `749a6c9959e8e37a8f327034cf81800bc0c89d37`. The Rust transaction rollback fault-injection test also passed on Windows and Ubuntu, with all Python, frontend, and compatibility jobs green on `44c3e5772552a87c64b98e7463668f8d14f599b7`.
- Earlier Rust CI failure was in `rust/src/server.rs` where `JoinHandle::join()` was called inside `.filter()`, attempting to move a handle through a shared reference. Later commits fixed the issue; latest full CI run passes.
- PR #6 (Dependabot `lucide-react` update) was closed without merging on 2026-12-08 because its lockfile was stale and frontend CI had failed. No PR #6 changes are present on `main`.
- HashCrypt already has an Astro/React/Tailwind frontend with reusable dashboard components and Playwright browser tests. Remaining UI task is parity/coverage and polish, not starting migration from scratch.
- Python remains the feature-complete/default product. Rust is incremental and should not become a user-selectable backend until behavior and storage semantics match.

## Remaining work, prioritized

### P0 — release blockers
- [x] Close stale PR #6 without merging; its dependency update is not required for the current release scope.
- [x] Add shared Python/Rust known-answer fixtures for 17 raw digests, eight salted variants, and LM, bcrypt, SHA-512crypt, and PHPass verification. Remaining cross-backend search/catalog parity is tracked under P1.
- [ ] Extend Rust lifecycle stress coverage. Existing tests cover persisted checkpoint recovery after server restart, stale persisted-job controls, checkpoint fingerprint/progress validation, concurrent duplicate pause requests, and idempotent terminal audit writes. A database-trigger fault-injection test now verifies terminal snapshot, idempotency event, and audit row all roll back together when audit persistence fails. Still add concurrent pause/resume/cancel race coverage.
- [ ] Finish cross-backend `/api/v1` contract verification. Both Flask and Axum already have backend-specific tests for versioned envelopes, hash/identify/catalog behavior, and explicit job capabilities; add a shared contract suite that asserts the same shared routes and error cases against both servers.
- [ ] Validate portable archives on separate clean Windows/Linux runners, then cover first-run data creation, launcher behavior, data retention, and upgrade/uninstall semantics. Fresh-runner archive verification passed on both Windows and Linux (2026-12-08): each downloaded and extracted the uploaded archive and reran CLI, adaptive bcrypt, launcher, dashboard, and health checks.
- [ ] Perform final security review: authentication/token lifecycle, host/origin/CSRF rules, upload limits, candidate budgets, plaintext retention/encryption, SQLite permissions, and default loopback-only exposure. Initial source review confirms loopback-only unauthenticated defaults, explicit protected HTTPS/basic-auth mode for Flask, optional bearer token plus loopback Host/Origin checks for Rust, bounded uploads/candidates, and private SQLite/upload permissions. Existing tests cover these controls; remaining work is an end-to-end deployment configuration review and adversarial edge-case pass.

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
