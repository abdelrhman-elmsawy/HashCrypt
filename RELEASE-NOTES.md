# HashCrypt 2.5.5

HashCrypt 2.5.5 is a stable maintenance release for Windows x64 and Linux x86_64, focused on reliable Python dashboard checkpoint persistence on Windows.

## Downloads

- Windows x64: hashcrypt-2.5.5-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.5-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Serialized Python checkpoint reads, writes, and deletion within the running process so dashboard polling cannot race an in-process checkpoint replacement.
- Added bounded exponential retry for transient Windows file-sharing and permission violations raised by atomic `os.replace`.
- Preserved the last known-good checkpoint when replacement ultimately fails, and cleaned up temporary checkpoint files on failure.
- Kept checkpoint content bounded and JSON-safe; no recovered plaintext is added to checkpoint files.
- Preserved the separate Python and Rust checkpoint formats and their existing same-backend resume semantics.

## Reliability and validation

- Python self-tests: **841 passed / 0 failed** on each supported version, Python 3.9–3.13.
- Rust crate tests: **84 passed / 0 failed** on Ubuntu and **83 passed / 0 failed** on Windows.
- Astro desktop/mobile Chromium browser suite: **158 passed**.
- Live Python Flask and Rust Axum browser integration: **43 passed**, including raw, salted, adaptive and encoded candidate searches, mixed hashlists, audit-history flows, lifecycle controls, and Rust process-restart checkpoint recovery.
- CodeQL analysis completed successfully for Rust, Python, JavaScript/TypeScript, and GitHub Actions.
- Windows x64 and Linux x86_64 portable builds and clean-runner extraction/smoke verification passed.
- The release workflow repeats release metadata validation, portable builds, clean-runner verification, and SHA-256 checks before publication.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose the Rust API through a public interface or reverse proxy.
- Python and Rust capabilities and checkpoint formats are not interchangeable. Resume is same-backend only.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
