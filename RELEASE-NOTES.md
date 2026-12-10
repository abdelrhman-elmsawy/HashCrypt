# HashCrypt 2.5.2 — Official Stable Release

HashCrypt 2.5.2 is an official stable patch release for Windows x64 and Linux x86_64.

## Downloads

- Windows x64: hashcrypt-2.5.2-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.2-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Security and reliability changes

- Hardened Astro static asset serving against parent-directory traversal and added a regression test that verifies an existing file outside the asset root cannot be served.
- Bounded Rust hashlist checkpoint metadata to 10 MiB and candidate inputs by count, per-entry size, and aggregate bytes.
- Removed duplicate hashlist checkpoint deserialization so validation and resume reuse the same validated, non-polymorphic DTO.
- Replaced request-sized preallocation in the Rust benchmark endpoint with incremental allocation after validation.
- Moved Rust known-answer protocol values into test fixtures.
- Removed test-time DES response generation and replaced test-time Joomla MD5 and NetNTLMv2 HMAC-MD5 generation with precomputed vectors.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only.
- Legacy Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 verification retains protocol-mandated historical algorithms. These paths are for verifying existing records only; they must not be used to create new credentials or encrypt new application data.
- Python dashboard checkpoints and Rust job checkpoints are distinct schemas. Resume is same-backend only; no cross-backend conversion is claimed.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

## Verification

- CI passed across Python 3.9–3.13, Windows compatibility, Rust on Windows and Ubuntu, Astro desktop/mobile browser tests, and distribution builds.
- Portable Windows x64 and Linux x86_64 builds and clean-runner smoke verification passed.
- CodeQL analysis completed for Python, JavaScript/TypeScript, Rust, and GitHub Actions.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
