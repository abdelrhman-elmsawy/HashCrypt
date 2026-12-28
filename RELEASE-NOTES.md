# HashCrypt 2.6.0

HashCrypt 2.6.0 (2026-12-28) is a security, dependency-modernization, and reliability release for Windows x64 and Linux x86_64 portable builds.

## Downloads

- Windows x64: hashcrypt-2.6.0-windows-x64.zip
- Linux x86_64: hashcrypt-2.6.0-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt (plus GitHub build-provenance attestations)

## Highlights

- **Supply-chain & CI hardening:** Pinned all GitHub Actions workflows to immutable commit SHAs, added GitHub artifact build-provenance attestations (`actions/attest-build-provenance`), required same-commit green CI before release publishing, generated ephemeral masked test passphrases in CI, added an advisory Python & Rust dependency audit job, synced `SECURITY.md` version validation in `check_release_metadata.py`, and enabled Cargo Dependabot monitoring.
- **Rust backend modernization:** Upgraded the RustCrypto family, `axum 0.8`, `rusqlite 0.44`, `base64 0.23`, `rpassword 8.0`, and migrated `rand` from `0.8` to `0.10` (`SysRng`, `TryRng`, `RngExt`, `SampleString`). Derived WPA PMK via `pbkdf2::pbkdf2_hmac_array` to eliminate zero-buffer CodeQL alerts (0 open alerts) and resolved all `cargo clippy --all-targets -- -D warnings` diagnostics.
- **Dashboard accessibility & frontend updates:** Replaced native `window.confirm()` dialogs across Audit History, Audit Jobs, Python Live Session, and Wordlists with an accessible `InlineConfirm` (`role="alertdialog"`) component, fixed light-mode footer contrast, removed duplicate sidebar icons, upgraded Astro (`7.5.3`), `@astrojs/react`, `lucide-react`, `@playwright/test`, and resolved `npm audit` findings with a `domutils` override.
- **Test reliability:** Stabilized parallel Rust server tests (`lock_env`, `lock_idle_job_lifecycle`, debug bcrypt completion deadlines) and updated live browser history verification to poll until asynchronous Rust SQLite audit rows commit.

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
