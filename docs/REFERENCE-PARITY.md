# HashCrypt feature parity review

Reviewed on 2026-12-06 against [xismail606/Hash-Cracker](https://github.com/xismail606/Hash-Cracker).

This is a capability comparison, not a directive to copy the reference implementation. HashCrypt keeps its existing Python package, Flask dashboard, SQLite store, CLI, and MIT license.

## Already implemented in HashCrypt

- Hash identification and explicit algorithm selection for ambiguous digest shapes.
- Dictionary and bounded brute-force audits.
- MD5, MD4, NTLM, LM, SHA-1/SHA-2/SHA-3, BLAKE2, and RIPEMD-160 support.
- Eight explicit salted fast-hash formats.
- Bounded Passlib-backed bcrypt, sha512crypt, and phpass verification.
- Mixed-algorithm multi-target hashlist audits with algorithm-qualified targets, shared candidate accounting, LM half-hash support, and per-target history records. Adaptive formats remain single-target; salted formats retain the legacy single-algorithm hashlist workflow.
- Dictionary mutation rules with candidate limits.
- Benchmark, progress rate, ETA, pause/resume, stop, and crash-safe dashboard checkpoints.
- CSV/JSON history export, history filtering, aggregate statistics, and dashboard analytics.
- Optional encrypted retention of recovered plaintext.
- Dark/light dashboard themes and a Windows portable launcher.
- CI coverage across Python 3.9–3.13 and Windows compatibility jobs.

## Reference capabilities not yet at parity

| Reference capability | HashCrypt status | Recommended treatment |
|---|---|---|
| Mixed-algorithm hashlist in one candidate pass | Implemented in Python CLI and Flask dashboard; each target records its own algorithm | Add browser-level coverage and retain exact candidate-based accounting as formats evolve |
| Adaptive hashes inside a hashlist | Not implemented | Keep excluded until a safe, explicit per-target candidate budget and runtime model are designed |
| React/Astro component-based dashboard | Current dashboard is server-rendered Flask HTML with a large inline CSS/JS template | Consider a separately built frontend only after API contracts and packaging are stabilized |
| Rust backend alongside Python | Not implemented | Treat as a separate major milestone; require Python/Rust parity tests before exposing backend selection |
| Cross-backend shared audit database and encryption parity | Not applicable until a second backend exists | Design storage migrations and encrypted-value compatibility before implementation |
| Dedicated frontend component/unit test suite | Current CI validates inline dashboard JavaScript syntax and backend self-tests | Add browser-level/component tests as part of any frontend extraction |

## Launcher behavior

`Start-HashCrypt.bat` is shipped in the Windows portable ZIP beside `hashcrypt.exe`. It checks the local health endpoint, reuses an already-running HashCrypt dashboard, otherwise starts the bundled executable and opens the browser after readiness.

## Quality gates for the next implementation phases

1. Mixed-algorithm hashlist: complete CI validation across supported Python and Windows versions, then add additional regression vectors for less-common formats.
2. Dashboard architecture: preserve the existing API, keyboard accessibility, responsive layouts, theme preference, and offline/local operation.
3. Rust backend: implement only after the Python behavior is frozen; require shared test vectors, storage migration tests, and cross-backend parity for every supported format.
4. Release engineering: test Windows portable ZIP contents and launcher startup in CI; keep version metadata and workflow labels synchronized.

Only implement capabilities that can be validated end-to-end. Do not claim Rust or React/Astro support until those components actually exist in HashCrypt.
