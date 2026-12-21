# HashCrypt 2.5.8

HashCrypt 2.5.8 is a maintenance release for Windows x64 and Linux x86_64. It refreshes the Astro dashboard dependencies and preserves the frontend dependency constraints used by the project.

## Downloads

- Windows x64: hashcrypt-2.5.8-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.8-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Updated Astro from 7.5.0 to 7.5.2, including the compatible internal Astro dependency updates.
- Updated Lucide React from 1.89.0 to 1.94.0.
- Reconciled package.json and package-lock.json so both frontend updates are represented consistently.
- Preserved the explicit css-what override in both frontend dependency manifests while reconciling the Dependabot changes.
- Kept the Astro frontend version independent from the Python package/archive version and the experimental Rust crate version.

## Reliability and validation

- CI passed for the release source commit, including Python compatibility across supported versions, Rust formatting/Clippy/tests on Windows and Ubuntu, Astro desktop/mobile browser tests, live Python/Rust integration, and Python source/wheel distribution checks.
- Windows x64 and Linux x86_64 portable archives built successfully.
- Both extracted portable archives passed clean-runner smoke verification.
- The release workflow generates SHA-256 checksums and build provenance, then publishes the release only after the required build and verification jobs succeed.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping.
- Python and Rust have distinct worker models and checkpoint contracts. Resume remains same-backend only.
- Job snapshots and checkpoint metadata are redacted. Recovered plaintext is not retained by default; encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
