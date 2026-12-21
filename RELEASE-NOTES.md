# HashCrypt 2.5.9

HashCrypt 2.5.9 is a maintenance release focused on Python Jobs API cancellation consistency and live Hashlist checkpoint reliability for Windows x64 and Linux x86_64 portable builds.

## Downloads

- Windows x64: hashcrypt-2.5.9-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.9-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Made repeated cancellation requests for the same Python job idempotent while cancellation is in progress or after the job reaches `cancelled`, returning HTTP 200 with the current job snapshot.
- Kept other unsupported state transitions distinct: they continue to return HTTP 409, while unknown job IDs return HTTP 404.
- Improved the live Hashlist checkpoint-discard regression workflow by waiting for the UI to synchronize with the newly started job ID and confirming that the available checkpoint belongs to that job.
- Updated the API contract, Python Jobs API documentation, and live backend tests to match the implemented behavior.

## Reliability and validation

- The release workflow builds the Windows x64 and Linux x86_64 portable archives.
- Each extracted archive is verified on a clean runner before publication.
- The release workflow generates SHA-256 checksums and build provenance, and publishes only after the required build and verification jobs succeed.
- CI validation for this release is tied to the exact release source commit.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping.
- Python and Rust have distinct worker models and checkpoint contracts. Resume remains same-backend only.
- Job snapshots and checkpoint metadata are redacted. Recovered plaintext is not retained by default; encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
