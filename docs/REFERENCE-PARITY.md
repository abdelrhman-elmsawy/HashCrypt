# HashCrypt feature parity review

Reviewed on 2026-12-07 against [xismail606/Hash-Cracker](https://github.com/xismail606/Hash-Cracker), including its Python package, Astro/React frontend, Rust workspace, API contracts, and implementation specs.

This is a behavior-level comparison, not a directive to copy the reference architecture or its branding. HashCrypt retains its Python package, Flask dashboard, SQLite store, CLI, and MIT license. Features are counted as implemented only where the corresponding behavior exists in the target repository; a similarly named module or a catalog entry alone is not parity.

## Feature matrix

| Reference capability | HashCrypt Python / dashboard | HashCrypt Rust backend | Parity |
|---|---|---|---|
| Hash identification and explicit selection | Implemented, including ambiguity handling | Basic digest-shape identification and explicit digest selection | Python: yes; Rust: partial |
| Fast digest algorithms (MD4, MD5, NTLM, SHA family, SHA-3, BLAKE2, RIPEMD-160) | Implemented | Implemented for the formats listed by `rust/src/lib.rs` | Yes for listed Rust formats |
| LM | Implemented, including half-hash comparison | Not implemented | Python only |
| Salted fast hashes (password+salt / salt+password) | Eight explicit formats plus manual salt handling | Eight explicit formats with bounded single-target dictionary search and API support; excluded from hashlist | Partial parity |
| Adaptive hashes (bcrypt, sha512crypt, phpass) | Optional Passlib-backed verification with work-factor and candidate limits | Bounded bcrypt, SHA-512crypt, portable PHPass, and LM single-target dictionary search in library, CLI, and API (128 candidates; bcrypt cost 4–12; SHA-512crypt rounds ≤1,000,000; PHPass rounds ≤13; LM full/first-half; all listed in API catalog) | Partial parity |
| Dictionary and brute-force search | Implemented | Implemented for digest formats | Python: yes; Rust: partial |
| Mixed-algorithm multi-target hashlist | Implemented in Python CLI and dashboard | Implemented for Rust digest formats | Partial parity (format restrictions differ) |
| Adaptive/salted formats in a hashlist | Intentionally restricted; adaptive remains single-target and salted hashlist uses its documented legacy flow | Salted and bcrypt searches are single-target only; neither is supported in Rust hashlist mode | Not at parity |
| Mutation rules | Implemented with deduplication and a 250,000-candidate ceiling | Not implemented in current Rust crate | Python only |
| Candidate budgets | Implemented; default 1,000,000, hard maximum 10,000,000 | Implemented for Rust candidate search | Yes, with interface differences |
| Progress, throughput, ETA, benchmark | CLI/dashboard progress and benchmark implemented | CLI search metrics exist; dedicated parity benchmark surface is incomplete | Partial |
| Cancel / pause / resume | Dashboard supports cooperative cancel and pause/resume | No Rust audit-job lifecycle endpoints | Python only |
| Crash-safe checkpoint and restart recovery | Dashboard checkpoint/restore implemented for supported Python jobs | No Rust checkpoint/recovery implementation | Python only |
| SQLite audit history, filtering, stats, CSV/JSON export, clear-all | Implemented | Shared SQLite history, stats, export, and clear-history commands implemented | Broad parity; verify edge-case schema parity |
| Encrypted retained plaintext | Optional AES-GCM in Python | HCPT v1 AES-GCM envelope compatibility implemented for Rust CLI storage | Broad parity; API unlock/session parity incomplete |
| Optional password-protected remote dashboard | Supported by Python server configuration | Rust API binds loopback by default and has no remote authentication | Python only |
| API formats catalog | Python server-authoritative catalog | Rust catalog endpoint describes digest, salted, bcrypt, SHA-512crypt, PHPass, and LM formats | Partial |
| Astro/React/Tailwind dashboard with reusable components | Flask server-rendered templates and static JS/CSS | No component frontend | Not at parity |
| Component/browser-level frontend tests | Python/backend and inline JS checks | Rust unit/API tests exist for current narrow surface | Not at parity |
| Packaging, setup, serve, uninstall scripts | Python and Rust scripts exist in target repository | Basic scripts exist; validate full portable/release parity separately | Partial |

## Confirmed HashCrypt features

The current Python product already includes:
- Hash identification, dictionary search, bounded brute-force, and mixed-algorithm hashlist processing.
- MD4, MD5, NTLM, LM, SHA-1/SHA-2/SHA-3, BLAKE2, and RIPEMD-160.
- Eight explicit salted fast-hash formats and optional bounded bcrypt, sha512crypt, phpass, and LM verification.
- Mutation rules, candidate budgets, progress/ETA, benchmark, cancellation, pause/resume, and crash-safe dashboard checkpoints.
- SQLite audit history, filtering, aggregate statistics, CSV/JSON export, clear-all, and optional AES-GCM encrypted plaintext retention.
- Flask dashboard, manual light/dark theme, local uploads with size limits, optional password-protected remote mode, and Windows portable launcher.

The current Rust crate is a useful second implementation, but it is not yet a full parity backend. It includes a digest engine, eight explicit salted formats, bounded single-target bcrypt, SHA-512crypt, PHPass, and LM dictionary search, hashlist/dictionary/brute-force commands, SQLite history/export/clear commands, HCPT v1 encryption, and a small Axum API for health, format catalog, hashing, salted, bcrypt, SHA-512crypt, PHPass, and LM candidate search, and identification. All four adaptive formats appear in the API catalog but remain excluded from hashlist and brute-force modes. Rust still lacks mutation rules, pause/resume/checkpoint recovery, remote authenticated hosting, and the Python dashboard UI.

## Remaining implementation work (priority order)

1. **Rust format parity:** add LM using bounded work factors and candidate budgets; add shared Python/Rust known-answer vectors for every format.
2. **Rust job lifecycle:** add audit submission/status, cancel, pause/resume, persisted checkpoints, and restart recovery; verify candidate accounting and source-file integrity.
3. **Rust API security:** add session/CSRF protection for state-changing endpoints and an explicit authenticated remote mode before allowing non-loopback binding. Keep loopback-only as the safe default.
4. **Backend selection:** define one stable backend interface and configuration, and run the same contract tests against Python and Rust before exposing a user-facing switch.
5. **Frontend architecture:** only then extract the dashboard into Astro/React/Tailwind, preserving the existing local/offline workflow, API behavior, accessibility, responsive layout, theme preference, and upload limits.
6. **Release validation:** test Windows/Linux packages, setup/serve/uninstall flows, and release artifacts end-to-end.

## CI status at review time

The latest observed GitHub Actions CI run at the time of this review completed successfully for commit `4460c6d273a8dd132e2081c752c7a1b3da4e5f54` (2026-12-07). Subsequent feature commits are validated by their own CI runs. This confirms the configured CI suite passed for that commit; it does not establish feature parity for capabilities that are not implemented.

## Rules for future parity claims

- Do not infer support from a README bullet, format label, or dependency alone; require an end-to-end implementation and tests.
- Keep the Python implementation usable while Rust parity is developed.
- Do not expose a Rust backend selector until the same behavior and storage semantics are covered by parity tests.
- Preserve authorized-use messaging, bounded candidate budgets, local-first operation, and plaintext-retention safeguards.
