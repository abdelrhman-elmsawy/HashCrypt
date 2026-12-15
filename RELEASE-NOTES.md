# HashCrypt 2.5.7

HashCrypt 2.5.7 is a stable feature and reliability release for Windows x64 and Linux x86_64. It completes the Python Jobs API lifecycle and connects the Astro Python Live Session to the same ID-based API contract.

## Downloads

- Windows x64: hashcrypt-2.5.7-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.7-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Highlights

- Added Python Jobs API create, list, per-job detail, pause, resume, cancel, checkpoint inspection, and checkpoint discard.
- Assigned stable opaque IDs to Python jobs and bound every lifecycle/checkpoint operation to the matching ID. Lifecycle ID checks are repeated under the worker lock to prevent stale requests from affecting a replacement worker.
- Kept Python checkpoints server-owned. Snapshots and checkpoint metadata do not expose target hashes, salts, candidate lists, private file paths, mutation rules, or recovered plaintext.
- Restored a checkpoint after a Python process restart as an interrupted job snapshot and resume it through the same job ID, without sending candidate data back to the browser.
- Routed Astro Python Live Session through the Jobs API, while retaining a narrow compatibility bridge for older Python servers that advertise list-only Jobs capabilities.
- Displayed checkpoint validation failures in the dashboard and provided an explicit discard action for unavailable checkpoints after the job is inactive.
- Python remains a single-worker-per-process backend. Rust retains its separate asynchronous multi-job lifecycle; shared route names do not imply identical backend execution models.

## Reliability and validation

- Python self-tests: **859 passed / 0 failed** on each supported version, Python 3.9–3.13.
- Rust formatting, Clippy, and crate tests passed on Ubuntu and Windows; SQLite interoperability passed.
- Astro desktop/mobile Chromium browser suite: **162 passed**.
- Live Python Flask and Rust Axum browser integration: **43 passed**.
- Python source and wheel distributions built successfully.
- The release workflow builds Windows x64 and Linux x86_64 portable archives, verifies each on a clean runner, generates SHA-256 checksums and build provenance, and publishes the release only after those checks succeed.

## Compatibility and security notes

- Python and Rust have distinct worker models and checkpoint contracts. Python supports one current worker per process; Rust supports multiple asynchronous jobs. Resume remains same-backend only.
- Older Python versions that advertise list-only Jobs capabilities remain supported by the frontend compatibility bridge.
- Job snapshots and checkpoint metadata are redacted. Recovered plaintext is not retained by default; encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Rust remains experimental and loopback-only. Do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
