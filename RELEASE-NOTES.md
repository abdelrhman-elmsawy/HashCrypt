# HashCrypt 2.5.0

HashCrypt 2.5.0 is a feature release for Windows x64 and Linux x86_64. It advances the Python application, completes the major Astro dashboard UI migration, and expands the experimental Rust backend while keeping Python as the default full-featured application.

## Downloads

- **Windows x64:** `hashcrypt-2.5.0-windows-x64.zip` — portable `hashcrypt.exe`, `Start-HashCrypt.bat`, local Astro dashboard, README, and license.
- **Linux x86_64:** `hashcrypt-2.5.0-linux-x86_64.tar.gz` — portable `hashcrypt` executable, local Astro dashboard, README, and license.
- **SHA-256:** `SHA256SUMS.txt` verifies both archives.
- **Build provenance:** `BUILD-PROVENANCE.txt` records the source commit, package version, and GitHub Actions workflow run used to produce the release assets.

## Highlights

- Candidate verification is implemented for all 18 formats in the reference format table across Python and Rust, including Kerberos 5 TGS-REP/AS-REP etype 23, WPA PMKID, and WPA EAPOL capture formats. Encoded/adaptive formats retain strict candidate and work-factor bounds.
- Rust supports bounded salted and adaptive workflows in hashlist and brute-force modes, mixed-format hashlists, asynchronous mutation expansion, persisted job lifecycle state, and checkpoint resume with exact original candidate ordering.
- Astro + React is the production dashboard UI for hash analysis, Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks. Desktop/mobile browser tests cover core workflows, accessibility, responsive layouts, and malformed API responses.
- Python and Rust history unlock/lock APIs share the same explicit plaintext-reveal model, short-lived in-memory sessions, redacted defaults, no-store responses, and HCPT v1 AES-256-GCM encrypted-audit interoperability.
- Portable smoke verification exercises saved wordlist upload/list/read/delete, application-data persistence across restart, audit-history continuity, encrypted-history unlock/lock, and Python checkpoint inspect/discard.
- Rust checkpoint read and resume responses identify API version and backend explicitly; the adapter rejects mismatched or unsupported responses.

## Security and compatibility

- Python remains the default, feature-complete application. The Rust backend remains experimental; the Rust API is loopback-only and is not approved for remote hosting.
- Python dashboard checkpoints and Rust async-job checkpoints are distinct version-1 schemas with different candidate-source models. Resume is same-backend only; no cross-backend conversion is claimed.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- The portable archives are console applications, not native desktop GUI installers. The Windows executable is not code-signed.
- Linux x86_64 is built on Ubuntu 22.04 and requires a compatible glibc.

## Verification

- CI run [48447455514](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48447455514) passed all 11 jobs on the release-candidate source, including Python 3.9–3.13, Windows compatibility, Rust on Ubuntu/Windows, Astro desktop/mobile browser tests, and source/wheel builds.
- Portable verification run [48446674595](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674595) passed Windows/Linux builds and clean-runner smoke tests (4/4 required jobs).
- CodeQL run [48446675296](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446675296) passed Python, JavaScript/TypeScript, Rust, and GitHub Actions analysis (4/4).

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
