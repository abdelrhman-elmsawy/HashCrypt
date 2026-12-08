# HashCrypt feature parity review

Reviewed on 2026-12-08 against [xismail606/Hash-Cracker](https://github.com/xismail606/Hash-Cracker), including its Python package, Astro/React frontend, Rust workspace, API contracts, and implementation specs.

This is a behavior-level comparison, not a directive to copy the reference architecture or its branding. HashCrypt retains its Python package, Flask dashboard, SQLite store, CLI, and MIT license. Features are counted as implemented only where the corresponding behavior exists in the target repository; a similarly named module or a catalog entry alone is not parity.

The current Python/Rust endpoint and payload differences are inventoried in [the API contract](API-CONTRACT.md). A versioned `/api/v1` contract is now implemented for shared hash/format operations and Rust job lifecycle operations; Python advertises only the job capabilities it actually supports. The backend adapter gates operations using those explicit capabilities. Full backend behavior and storage parity is still incomplete.

## Feature matrix

| Reference capability | HashCrypt Python / dashboard | HashCrypt Rust backend | Parity |
|---|---|---|---|
| Hash identification and explicit selection | Implemented, including ambiguity handling and recognition-only signatures for yescrypt, Kerberos 5, and WPA EAPOL captures | Basic digest-shape identification and explicit digest selection | Python: search capability for selected encoded formats; remaining signatures are identify-only; Rust: partial |
| Fast digest algorithms (MD4, MD5, NTLM, SHA family, SHA-3, BLAKE2, RIPEMD-160) | Implemented | Implemented for the formats listed by `rust/src/lib.rs` | Yes for listed Rust formats |
| LM | Implemented, including half-hash comparison | Bounded single-target dictionary search (full or first-half hash; 128-candidate cap) | Partial parity |
| Salted fast hashes (password+salt / salt+password) | Eight explicit formats plus manual salt handling | Eight explicit formats support single-target dictionary search, mixed hashlist search, bounded brute-force with explicit salt, and API support; hashlist is capped at 128 targets | Broad parity with bounded Rust limits |
| Adaptive hashes (bcrypt, sha512crypt, phpass, LM) | Optional Passlib-backed verification with work-factor and candidate limits; encoded/slow formats are capped at 128 candidates | Bounded bcrypt, SHA-512crypt, portable PHPass, and LM now support dictionary, mixed hashlist, and brute-force search (128 candidates per target; bcrypt cost 4–12; SHA-512crypt rounds ≤1,000,000; PHPass rounds ≤13; LM full/first-half); all are listed in the API catalog | Broad search parity with explicit Rust limits |
| Additional encoded formats | Python single-target dictionary verification now supports MD5-crypt, SHA-256-crypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA1/SHA256, Django SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2 (id/i/d), NetNTLMv1/NetNTLMv2 challenge-response captures, and WPA PMKID (22000); WPA EAPOL remains identify-only; Joomla uses password+salt ordering | Not implemented for these additional formats | Python: partial reference-format coverage; Rust: pending | 
| Dictionary and brute-force search | Implemented | Implemented for raw digest, eight salted, and four adaptive formats; adaptive brute-force is limited to 128 total candidates | Broad parity with bounded Rust limits |
| Mixed-algorithm multi-target hashlist | Implemented in Python CLI and dashboard | Rust supports digest, eight salted, and four adaptive formats; salted/adaptive lists are capped at 128 targets and adaptive candidate lists at 128 entries | Broad parity with bounded Rust limits |
| Adaptive/salted formats in a hashlist | Python keeps its existing capability restrictions and advertises only supported operations | Rust supports all eight fast salted formats and bcrypt/SHA-512crypt/PHPass/LM in mixed hashlists with explicit target/candidate bounds | Rust capability implemented; Python behavior remains distinct |
| Mutation rules | Implemented with deduplication and a 250,000-candidate ceiling | Implemented for digest dictionary/hashlist CLI and the bounded `/api/v1/mutate` endpoint in both Python and Rust; not integrated into Rust asynchronous jobs | Python and Rust CLI/API; asynchronous-job integration remains incomplete |
| Candidate budgets | Implemented; default 1,000,000, hard maximum 10,000,000 | Implemented for Rust candidate search | Yes, with interface differences |
| Progress, throughput, ETA, benchmark | CLI/dashboard progress and benchmark implemented | CLI search metrics exist; dedicated parity benchmark surface is incomplete | Partial |
| Cancel / pause / resume | Dashboard supports cooperative cancel and pause/resume | Async job API supports status/progress plus pause/resume/cancel; active execution remains process-local | Partial parity |
| Crash-safe checkpoint and restart recovery | Dashboard checkpoint/restore implemented for supported Python jobs | SQLite stores metadata and portable version-1 checkpoints; after restart, clients retrieve the checkpoint and re-submit the identical ordered candidate list. Snapshots flush every 16 candidates and on state transitions; checkpoint resume validates version, progress counters, ordered-candidate fingerprint, and match-state consistency. Terminal Rust jobs now create one idempotent SQLite audit-history row in the same transaction as the final job snapshot; recovered candidate plaintext is never written to either record | Partial parity |
| SQLite audit history, filtering, stats, CSV/JSON export, clear-all | Implemented | Shared SQLite history, stats, export, and clear-history commands implemented | Broad parity; verify edge-case schema parity |
| Encrypted retained plaintext and unlock sessions | Optional AES-GCM in Python; versioned unlock/lock API uses verified passphrases and 15-minute memory-only sessions | HCPT v1 AES-GCM envelope compatibility plus matching versioned unlock/lock API, explicit plaintext opt-in, and 15-minute memory-only sessions | Broad parity; session tokens are process-local and never persisted |
| Optional password-protected remote dashboard | Supported by Python server configuration, host allowlist, HTTPS, and same-origin protections | Rust API remains loopback-only, supports optional bearer-token authentication, and validates Host/Origin; remote hosting is intentionally disabled | Partial; no remote Rust mode |
| API formats catalog | Python server-authoritative catalog | Rust catalog endpoint describes digest, salted, bcrypt, SHA-512crypt, PHPass, and LM formats | Partial |
| Astro/React/Tailwind dashboard with reusable components | Separate Astro/React/Tailwind frontend uses the Python v1 adapter; Flask remains the default full-featured dashboard | The same frontend can connect to the Rust API through the adapter; Rust ships no native UI | Partial; full Flask-to-Astro feature migration is incomplete |
| Component/browser-level frontend tests | Astro Playwright desktop/mobile tests cover core views and adapter flows; full workflow/accessibility/error coverage remains incomplete | Rust unit/API tests cover the backend contract, not a native UI | Partial |
| Packaging, setup, serve, uninstall scripts | Python and Rust scripts exist in target repository | Basic scripts exist; validate full portable/release parity separately | Partial |

## Shared digest known-answer vectors

`test-vectors/hash-digests.json` is the shared source of truth for raw UTF-8 digest vectors and all eight explicit password/salt concatenation variants. The Python self-test runner and Rust crate test both load this same JSON file; they do not maintain copied expected values. The current fixture covers 17 raw formats (including NTLM, MD4, RIPEMD-160 and BLAKE2) and all eight fast salted formats. The salted vectors pass the password and salt separately to Rust and apply the documented salt position in Python.

The fixture now includes shared known-answer targets for LM, portable PHPass, bcrypt, and SHA-512crypt, and both the Python self-test runner and Rust crate test verify those same encoded targets. bcrypt and SHA-512crypt retain dedicated format validation and bounded-search tests in addition to the shared cross-backend known-answer vectors; they are not interchangeable with raw digests. The vectors use synthetic test strings only.

## Recognition-only reference formats

The Python identifier retains recognition-only signatures for yescrypt, Kerberos 5, and WPA EAPOL captures. Fourteen of the 18 reference formats now have bounded Python candidate-search support; WPA PMKID (22000) is also supported, while EAPOL remains identify-only. Rust support for these additional Python formats is still pending. Some formats have multiple vendor-specific encodings; an unmatched variant must remain unknown rather than being guessed from a weak fingerprint.

## Confirmed HashCrypt features

The current Python product already includes:
- Hash identification, dictionary search, bounded brute-force, and mixed-algorithm hashlist processing.
- MD4, MD5, NTLM, LM, SHA-1/SHA-2/SHA-3, BLAKE2, and RIPEMD-160.
- Eight explicit salted fast-hash formats; bounded bcrypt, sha512crypt, phpass, LM, MD5-crypt, SHA-256-crypt, PBKDF2-HMAC variants, Django PBKDF2/SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2, NetNTLMv1/NetNTLMv2, and WPA PMKID verification in Python.
- Mutation rules, candidate budgets, progress/ETA, benchmark, cancellation, pause/resume, and crash-safe dashboard checkpoints.
- SQLite audit history, filtering, aggregate statistics, CSV/JSON export, clear-all, and optional AES-GCM encrypted plaintext retention.
- Flask dashboard, manual light/dark theme, local uploads with size limits, optional password-protected remote mode, and Windows portable launcher.

The current Rust crate is a useful second implementation, but it is not yet a full parity backend. It includes a digest engine, eight explicit salted formats, bounded bcrypt, SHA-512crypt, PHPass, and LM verification across dictionary, mixed hashlist, and bounded brute-force search, SQLite history/export/clear commands, HCPT v1 encryption, and an Axum API for health, format catalog, hashing, candidate search, identification, and asynchronous job lifecycle. Salted hashlists are capped at 128 targets; adaptive hashlists and brute-force searches are capped at 128 candidates per target. Job metadata/checkpoints persist in SQLite without candidate plaintext; after restart, callers must retrieve the saved checkpoint and re-submit the exact ordered candidate list. Rust and Python both expose the bounded `/api/v1/mutate` endpoint; Rust also expands bounded mutation rules inside asynchronous job creation before checkpoint fingerprinting, so resume requires the exact expanded ordered candidate list. Both backends now expose matching history unlock/lock sessions; plaintext remains redacted unless explicitly requested with a valid in-memory session. Remaining gaps include authenticated remote hosting, a shared backend-selection contract, completing the Flask-to-Astro dashboard migration, and expanding end-to-end coverage across the full dashboard workflow.

## Remaining implementation work (priority order)

1. **Parity vectors and remaining Rust formats:** Shared Python/Rust known-answer vectors cover 17 raw digest formats, all eight explicit salted variants, and encoded test targets for LM, bcrypt, SHA-512crypt, and PHPass. New Python-only tests now cover MD5-crypt, SHA-256-crypt, PBKDF2-HMAC variants, Django PBKDF2/SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2, NetNTLMv1/NetNTLMv2, and WPA PMKID, including work-factor and capture-input bounds. Add shared Python/Rust known-answer vectors and Rust implementations for the new formats, including malformed encodings, work-factor boundaries, Unicode, and negative verification cases.
2. **Job lifecycle hardening:** Rust exposes versioned asynchronous job create/read/pause/resume/cancel/checkpoint routes, versioned JSON error envelopes, SQLite snapshots, and idempotent terminal audit-history writes. Checkpoint versioning and candidate-list fingerprint validation are implemented. Mutation rules are expanded before job execution, and the checkpoint fingerprint binds the expanded ordered list; restart recovery requires that exact expanded list. Concurrent duplicate pause, resume, and cancel transitions have explicit race tests. Remaining work is broader crash-boundary/restart integration coverage under interrupted persistence.
3. **Rust API security:** optional bearer-token authentication is now available for local API use, and non-loopback binding remains disabled. Before any remote mode, add a separately reviewed TLS/reverse-proxy model, origin/CSRF protections, token lifecycle/rotation, and explicit deployment guidance.
4. **Backend selection:** finish normalizing Python/Rust job response shapes, expand shared contract tests across both implementations, and connect backend selection/configuration through the adapter. Do not expose a user-facing backend switch until behavioral and storage semantics match.
5. **Frontend architecture:** the Astro/React/Tailwind frontend and desktop/mobile Playwright suite now exist. Complete the migration from the Flask dashboard and expand browser coverage for the full local workflow, API behavior, accessibility, responsive layout, theme preference, and upload limits.
6. **Release validation:** Windows/Linux portable packages, bundled CLI/dashboard smoke tests, clean-runner extraction checks, and release asset publication are covered by CI. Setup/uninstall script behavior still merits a dedicated functional matrix if those flows become release-critical.

## CI status at review time

The latest GitHub Actions CI run [47984275863](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47984275863) passed all 11 jobs on commit `2f05d7be73ccd977d26035394d0d8ead54013966` (2026-12-08), including Python 3.9–3.13, Windows compatibility, Rust tests on Ubuntu and Windows, SQLite interoperability, Astro/Playwright desktop and mobile tests, and source/wheel builds. The portable release workflow [47984275780](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/47984275780) passed both platform builds, clean-runner verification, checksum generation, and publication. A passing configured CI suite does not establish feature parity for capabilities that remain unimplemented.

## Rules for future parity claims

- Do not infer support from a README bullet, format label, or dependency alone; require an end-to-end implementation and tests.
- Keep the Python implementation usable while Rust parity is developed.
- Do not expose a Rust backend selector until the same behavior and storage semantics are covered by parity tests.
- Preserve authorized-use messaging, bounded candidate budgets, local-first operation, and plaintext-retention safeguards.
