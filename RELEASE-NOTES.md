# HashCrypt 2.5.4

HashCrypt 2.5.4 is a stable maintenance release for Windows x64 and Linux x86_64.

## Downloads

- Windows x64: hashcrypt-2.5.4-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.4-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Completed behavior-level Flask-to-Astro migration verification for all 30 in-scope dashboard workflows: **30 Verified / 0 Partial / 1 no-migration-required**. The parity claim is about tested behavior, not pixel-identical rendering or identical backend capabilities.
- Added the dedicated Astro hashlist import experience with duplicate-aware preview, input validation, saved-library handoff, and explicit backend-specific limits.
- Improved wordlist lifecycle and cross-workspace synchronization, including save, refresh, replacement, deletion, stale-selection cleanup, and latest-response-wins handling.
- Expanded live Python session and Rust Audit Jobs workflows, including advertised lifecycle controls, salted and adaptive searches, mixed hashlist handling, capability-gated operations, and bounded candidate validation.
- Added and hardened backend-specific structural hash identification. Python exposes its declared signature catalog; Rust intentionally remains raw-hex-only for identification.
- Added cross-backend History pagination and filter verification, clearer empty CSV/JSON exports, safer concurrent History clearing, and sanitized storage/query failure responses.
- Strengthened Python and Rust checkpoint persistence, validation, process-restart recovery, resume/discard race handling, and idempotent Rust checkpoint deletion while preserving the separate Audit History record.

## Reliability and validation

- Expanded real-process integration tests across Python Flask and Rust Axum, including mixed raw hashlist formats, salted candidate order, adaptive limits, malformed target rejection, job/session lifecycle, History filters and exports, and checkpoint restart behavior.
- Expanded Astro desktop, tablet and mobile browser tests for navigation, accessible names, responsive overflow, workspace behavior, validation, retry, and error handling.
- Extended the portable smoke-test workflow to verify packaged dashboard behavior and user-data continuity, including Python checkpoint recovery after application restart.
- Release workflows validate release metadata, build Windows/Linux portable archives, re-open them on clean runners, generate SHA-256 checksums, and attach build provenance before publication.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose the Rust API through a public interface or reverse proxy.
- Python and Rust capabilities are not interchangeable. The UI follows each backend's advertised capabilities and limits; Python dashboard checkpoints and Rust job checkpoints use separate schemas. Resume is same-backend only.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- The legacy Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 verification paths retain historical algorithms only for compatibility with existing records; they are not suitable for new credential storage or encryption.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

## Verification

- The behavior-level parity matrix records 30/30 operational dashboard workflows verified, with no Partial rows.
- The source commit's CI, CodeQL, Windows/Linux portable builds, and clean-runner verification must all pass before the release is published.
- CodeQL analysis completed successfully for Rust, Python, JavaScript/TypeScript, and GitHub Actions. Legacy DES remains isolated to LM and NetNTLMv1 compatibility verification and is not approved for new security-sensitive use.
- The release workflow attaches the Windows and Linux archives, SHA-256 checksums, and build provenance to the matching version tag.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
