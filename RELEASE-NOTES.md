# HashCrypt 2.6.1

HashCrypt 2.6.1 (2026-12-29) is a security, runtime-hardening, and reliability maintenance release for Windows x64 and Linux x86_64 portable builds.

## Downloads

- Windows x64: hashcrypt-2.6.1-windows-x64.zip
- Linux x86_64: hashcrypt-2.6.1-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt (plus GitHub build-provenance attestations)

## Highlights

- **Zero advisory warnings (`RUSTSEC-2026-0543` resolved):** Replaced the unmaintained `chrono` crate in the experimental Rust backend with a zero-dependency UTC time module (`rust/src/utc_time.rs`), bringing `cargo audit`, `pip-audit`, `npm audit`, and CodeQL all to `0` warnings and `0` open alerts.
- **Production Waitress server & hardened launchers:** Switched `hashcrypt web` and the Windows/Linux portable binaries to serve through Waitress (`--collect-all waitress`), hardened `Start-HashCrypt.bat` against `%~dp0` command interpolation while forcing UTF-8 console encoding, and stabilized `setup.ps1` and `serve.ps1` on Windows PowerShell 5.1.
- **Python CLI, engine & Web API fixes:** Added UTF-8 BOM stripping across wordlists and hashlists, fixed default `run_benchmark(None)` and end-of-list resume edge cases, preserved case and enforced structural/cost bounds for adaptive hashes (`bcrypt`, `sha512crypt`), redacted plaintext in `hashcrypt stats`, hardened Flask checkpoint validation (including Windows 8.3 path aliases), added `Cache-Control: no-store` and upload/benchmark locking, and fixed brute-force-only job starts via `POST /api/v1/jobs`.
- **Rust engine & API hardening:** Fixed `krb5tgs`/`krb5asrep` length panics, wrapped `GET`/`POST` job lifecycle endpoints in versioned v1 envelopes, eliminated `O(N^2)` checkpoint candidate hashing, added Python wordlist layout compatibility, tightened `Host`/`Origin` validation and per-route body limits, and added `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Dashboard UX, accessibility & website polish:** Eliminated mobile (`375x812`) horizontal overflow, made `InlineConfirm` focus Cancel on open so `Escape` dismisses immediately, synced Python Live Session active-to-terminal transitions with Overview and Audit History's Clear button, supported Rust `v2` checkpoints in `AuditJobs`, clarified CSV+JSON export labels, and polished the GitHub Pages site (`docs/site/`).

## Reliability and validation

- The release workflow builds the Windows x64 and Linux x86_64 portable archives.
- Each extracted archive is verified on a clean runner before publication.
- The release workflow generates SHA-256 checksums, `BUILD-PROVENANCE.txt`, and GitHub build-provenance attestations, and publishes only after the required build and verification jobs succeed.
- CI validation for this release is tied to the exact release source commit.

## Compatibility and security notes

- Python remains the default, feature-complete application; Rust remains experimental and loopback-only. Do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping.
- Python and Rust have distinct worker models and checkpoint contracts. Resume remains same-backend only.
- Job snapshots and checkpoint metadata are redacted. Recovered plaintext is not retained by default; encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- Legacy DES use remains limited to historical LM and NetNTLMv1 compatibility verification. It is not suitable for new credential storage, encryption, or other security-sensitive functionality.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
