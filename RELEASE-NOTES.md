# HashCrypt 2.5.6

HashCrypt 2.5.6 is a stable maintenance release for Windows x64 and Linux x86_64. It improves dashboard clarity by making the scope of backend job-capability reporting explicit.

## Downloads

- Windows x64: hashcrypt-2.5.6-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.6-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Renamed the Overview integration panel to **Job API capabilities**.
- Replaced ambiguous `Not supported` labels with `Not exposed by this API` when an operation is not exposed by the selected versioned Jobs API.
- Clarified the backend distinction: Python's v1 Jobs API is read-only, while Python audit start/pause/resume/stop and checkpoint operations are exposed through the separate Python Live Session workflow. Rust job lifecycle operations are exposed by its versioned Jobs API and managed in Audit Jobs.
- Added desktop/mobile browser regression coverage for Rust job capability reporting and Python's separately available live-session controls.
- This release clarifies UI reporting only; it does not add, remove, or change hash algorithms, backend job operations, authorization rules, or remote-hosting support.

## Reliability and validation

- Python self-tests: **841 passed / 0 failed** on each supported version, Python 3.9–3.13.
- Rust crate tests: **84 passed / 0 failed** on Ubuntu and **83 passed / 0 failed** on Windows.
- Astro desktop/mobile Chromium browser suite: **160 passed**.
- Live Python Flask and Rust Axum browser integration: **43 passed**.
- CodeQL analysis completed successfully for Rust, Python, JavaScript/TypeScript, and GitHub Actions.
- Windows x64 and Linux x86_64 portable builds and clean-runner extraction/smoke verification passed.
- Release metadata validation and Python source/wheel distribution builds passed. The release workflow repeats portable builds, clean-runner verification, and SHA-256 checks before publication.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose the Rust API through a public interface or reverse proxy.
- Python and Rust capabilities and checkpoint formats are not interchangeable. Resume is same-backend only.
- A capability flag describes only the API endpoint that returned it; it is not an application-wide feature inventory or an authorization decision. Server-side validation remains authoritative.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
