# HashCrypt feature parity review

Reviewed on 2026-12-07 against [xismail606/Hash-Cracker](https://github.com/xismail606/Hash-Cracker), including its Python package, Astro/React frontend, Rust workspace, API contracts, and implementation specs.

This is a behavior-level comparison, not a directive to copy the reference architecture or its branding. HashCrypt retains its Python package, Flask dashboard, SQLite store, CLI, and MIT license. Features are counted as implemented only where the corresponding behavior exists in the target repository; a similarly named module or a catalog entry alone is not parity.

The current Python/Rust endpoint and payload differences are inventoried in [the API contract and migration specification](API-CONTRACT.md). That document is a compatibility baseline and proposed client-side normalization contract; it does not claim that a unified versioned server API has shipped.

## Feature matrix

| Reference capability | HashCrypt Python / dashboard | HashCrypt Rust backend | Parity |
|---|---|---|---|
| Hash identification and explicit selection | Implemented, including ambiguity handling | Basic digest-shape identification and explicit digest selection | Python: yes; Rust: partial |
| Fast digest algorithms (MD4, MD5, NTLM, SHA family, SHA-3, BLAKE2, RIPEMD-160) | Implemented | Implemented for the formats listed by `rust/src/lib.rs` | Yes for listed Rust formats |
| LM | Implemented, including half-hash comparison | Bounded single-target dictionary search (full or first-half hash; 128-candidate cap) | Partial parity |
| Salted fast hashes (password+salt / salt+password) | Eight explicit formats plus manual salt handling | Eight explicit formats with bounded single-target dictionary search and API support; excluded from hashlist | Partial parity |
| Adaptive hashes (bcrypt, sha512crypt, phpass) | Optional Passlib-backed verification with work-factor and candidate limits | Bounded bcrypt, SHA-512crypt, portable PHPass, and LM single-target dictionary search in library, CLI, and API (128 candidates; bcrypt cost 4–12; SHA-512crypt rounds ≤1,000,000; PHPass rounds ≤13; LM full/first-half; all listed in API catalog) | Partial parity |
| Dictionary and brute-force search | Implemented | Implemented for digest formats | Python: yes; Rust: partial |
| Mixed-algorithm multi-target hashlist | Implemented in Python CLI and dashboard | Implemented for Rust digest formats | Partial parity (format restrictions differ) |
| Adaptive/salted formats in a hashlist | Intentionally restricted; adaptive remains single-target and salted hashlist uses its documented legacy flow | Salted and bcrypt searches are single-target only; neither is supported in Rust hashlist mode | Not at parity |
| Mutation rules | Implemented with deduplication and a 250,000-candidate ceiling | Implemented for digest dictionary/hashlist CLI and a bounded Rust-only `/api/v1/mutate` endpoint; not integrated into Rust asynchronous jobs | Python and Rust CLI; partial API parity |
| Candidate budgets | Implemented; default 1,000,000, hard maximum 10,000,000 | Implemented for Rust candidate search | Yes, with interface differences |
| Progress, throughput, ETA, benchmark | CLI/dashboard progress and benchmark implemented | CLI search metrics exist; dedicated parity benchmark surface is incomplete | Partial |
| Cancel / pause / resume | Dashboard supports cooperative cancel and pause/resume | Async job API supports status/progress plus pause/resume/cancel; active execution remains process-local | Partial parity |
| Crash-safe checkpoint and restart recovery | Dashboard checkpoint/restore implemented for supported Python jobs | SQLite stores metadata and portable version-1 checkpoints; after restart, clients retrieve the checkpoint and re-submit the identical ordered candidate list. Snapshots flush every 16 candidates and on state transitions; checkpoint resume validates version, progress counters, ordered-candidate fingerprint, and match-state consistency. Terminal Rust jobs now create one idempotent SQLite audit-history row in the same transaction as the final job snapshot; recovered candidate plaintext is never written to either record | Partial parity |
| SQLite audit history, filtering, stats, CSV/JSON export, clear-all | Implemented | Shared SQLite history, stats, export, and clear-history commands implemented | Broad parity; verify edge-case schema parity |
| Encrypted retained plaintext | Optional AES-GCM in Python | HCPT v1 AES-GCM envelope compatibility implemented for Rust CLI storage | Broad parity; API unlock/session parity incomplete |
| Optional password-protected remote dashboard | Supported by Python server configuration, host allowlist, HTTPS, and same-origin protections | Rust API remains loopback-only, supports optional bearer-token authentication, and validates Host/Origin; remote hosting is intentionally disabled | Partial; no remote Rust mode |
| API formats catalog | Python server-authoritative catalog | Rust catalog endpoint describes digest, salted, bcrypt, SHA-512crypt, PHPass, and LM formats | Partial |
| Astro/React/Tailwind dashboard with reusable components | Flask server-rendered templates and static JS/CSS | No component frontend | Not at parity |
| Component/browser-level frontend tests | Python/backend and inline JS checks | Rust unit/API tests exist for current narrow surface | Not at parity |
| Packaging, setup, serve, uninstall scripts | Python and Rust scripts exist in target repository | Basic scripts exist; validate full portable/release parity separately | Partial |

## Shared digest known-answer vectors

`test-vectors/hash-digests.json` is the shared source of truth for raw UTF-8 digest vectors and all eight explicit password/salt concatenation variants. The Python self-test runner and Rust crate test both load this same JSON file; they do not maintain copied expected values. The current fixture covers 16 raw formats (including NTLM, MD4, RIPEMD-160 and BLAKE2) and all eight fast salted formats. The salted vectors pass the password and salt separately to Rust and apply the documented salt position in Python.

The fixture intentionally does not claim adaptive-format parity: bcrypt, SHA-512crypt, PHPass and LM retain separate format-specific known-answer and validation tests because their encoded targets and verification semantics are not interchangeable with raw digests. The vectors use synthetic test strings only.

## Confirmed HashCrypt features

The current Python product already includes:
- Hash identification, dictionary search, bounded brute-force, and mixed-algorithm hashlist processing.
- MD4, MD5, NTLM, LM, SHA-1/SHA-2/SHA-3, BLAKE2, and RIPEMD-160.
- Eight explicit salted fast-hash formats and optional bounded bcrypt, sha512crypt, phpass, and LM verification.
- Mutation rules, candidate budgets, progress/ETA, benchmark, cancellation, pause/resume, and crash-safe dashboard checkpoints.
- SQLite audit history, filtering, aggregate statistics, CSV/JSON export, clear-all, and optional AES-GCM encrypted plaintext retention.
- Flask dashboard, manual light/dark theme, local uploads with size limits, optional password-protected remote mode, and Windows portable launcher.

The current Rust crate is a useful second implementation, but it is not yet a full parity backend. It includes a digest engine, eight explicit salted formats, bounded single-target bcrypt, SHA-512crypt, PHPass, and LM dictionary search, hashlist/dictionary/brute-force commands, SQLite history/export/clear commands, HCPT v1 encryption, and an Axum API for health, format catalog, hashing, candidate search, identification, and asynchronous job lifecycle. Job metadata/checkpoints persist in SQLite without candidate plaintext; after restart, callers must retrieve the saved checkpoint and re-submit the exact ordered candidate list. All adaptive and salted formats remain excluded from Rust hashlist and brute-force modes. Rust now has bounded mutation rules for digest dictionary and hashlist CLI searches, plus a Rust-only `/api/v1/mutate` endpoint; mutation expansion is not yet integrated into asynchronous jobs or exposed by the Python v1 API. Remaining gaps include authenticated remote hosting, a shared backend-selection contract, and the component-based dashboard.

## Remaining implementation work (priority order)

1. **Parity vectors and remaining Rust formats:** LM and the current adaptive formats now have bounded Rust implementations. Add shared Python/Rust known-answer vectors for every advertised format, then close remaining format-specific behavior gaps.
2. **Job lifecycle hardening:** the Rust API now supports asynchronous jobs, pause/resume/cancel, SQLite job history, and portable checkpoints. Finish crash-boundary tests, checkpoint versioning, and audit-history integration; durable history is capped at 1,000 records; restart recovery intentionally requires the caller to re-submit the exact candidate list.
3. **Rust API security:** optional bearer-token authentication is now available for local API use, and non-loopback binding remains disabled. Before any remote mode, add a separately reviewed TLS/reverse-proxy model, origin/CSRF protections, token lifecycle/rotation, and explicit deployment guidance.
4. **Backend selection:** define one stable backend interface and configuration, and run the same contract tests against Python and Rust before exposing a user-facing switch.
5. **Frontend architecture:** extract the dashboard into Astro/React/Tailwind with reusable components and browser-level tests, preserving the local/offline workflow, API behavior, accessibility, responsive layout, theme preference, and upload limits.
6. **Release validation:** test Windows/Linux packages, setup/serve/uninstall flows, and release artifacts end-to-end.

## CI status at review time

The GitHub Actions CI run `47734270749` completed successfully for commit `358f60a2d485d665c256c4f938927e639b6877db` (2026-12-07), including Rust tests on Ubuntu and Windows, Python compatibility tests, SQLite interoperability, and release distribution builds. Later commits are validated by their own CI runs. A passing configured CI suite does not establish feature parity for capabilities that remain unimplemented.

## Rules for future parity claims

- Do not infer support from a README bullet, format label, or dependency alone; require an end-to-end implementation and tests.
- Keep the Python implementation usable while Rust parity is developed.
- Do not expose a Rust backend selector until the same behavior and storage semantics are covered by parity tests.
- Preserve authorized-use messaging, bounded candidate budgets, local-first operation, and plaintext-retention safeguards.
