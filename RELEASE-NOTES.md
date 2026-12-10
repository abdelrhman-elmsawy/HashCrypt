# HashCrypt 2.5.1

HashCrypt 2.5.1 is a patch release for Windows x64 and Linux x86_64. It preserves the 2.5.0 feature set and completes the versioned response contract for Rust asynchronous job creation.

## Downloads

- Windows x64: hashcrypt-2.5.1-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.1-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Changes

- Rust POST /api/v1/jobs and POST /api/v1/jobs/hashlist now return api_version 1 and backend rust with the created job fields.
- Both shipped backend-adapter copies validate the envelope version and require the response backend to match the backend that advertised job-creation capability.
- Rust route tests assert the new envelope. Adapter tests reject wrong-version and wrong-backend responses. Astro desktop/mobile Playwright fixtures use the same contract.

## Included features

- Candidate verification for all 18 formats in the reference format table across Python and Rust, with format-specific candidate and work-factor bounds.
- Rust salted/adaptive search in hashlist and brute-force workflows, mixed-format hashlists, asynchronous mutation expansion, and same-backend checkpoint resume.
- Astro + React production dashboard workspaces for hash analysis, Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks.
- Python/Rust history unlock and lock APIs with short-lived in-memory sessions, explicit plaintext reveal, redacted defaults, no-store responses, and HCPT v1 AES-256-GCM encrypted-audit interoperability.
- Portable data-continuity smoke tests for wordlists, audit history, encrypted-history unlock/lock, and Python checkpoint recovery across restarts.

## Security and compatibility

- Python remains the default full-featured application; Rust remains experimental and loopback-only.
- Python dashboard checkpoints and Rust job checkpoints are distinct schemas. Resume is same-backend only; no cross-backend conversion is claimed.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Portable console applications, not native desktop installers. Windows executable is not code-signed; Linux target is x86_64 with compatible glibc.

## Verification

- CI run 48449113154 passed all 11 jobs, including Python 3.9–3.13, Windows compatibility, Rust on Windows/Ubuntu, Astro desktop/mobile browser tests, and source/wheel builds.
- Portable run 48449113076 passed Windows/Linux builds and both clean-runner verifications (4/4).
- CodeQL run 48449112829 passed Python, JavaScript/TypeScript, Rust, and GitHub Actions analysis (4/4).

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
