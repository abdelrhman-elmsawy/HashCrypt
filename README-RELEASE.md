# HashCrypt 2.5.2 — Official Stable Portable Builds

HashCrypt 2.5.2 is an official stable patch release for Windows x64 and Linux x86_64. It includes security hardening for the local Astro asset route, bounded Rust checkpoint validation, safer benchmark allocation, and updated known-answer test fixtures.

## Windows x64

Double-click Start-HashCrypt.bat. It starts the local dashboard in a separate server window, waits until the service is ready, and opens your browser at http://127.0.0.1:5000.

Manual PowerShell alternative:

```powershell
.\hashcrypt.exe --version
.\hashcrypt.exe --help
.\hashcrypt.exe web
```

## Linux x86_64

```bash
chmod +x ./hashcrypt
./hashcrypt --version
./hashcrypt --help
./hashcrypt web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop the dashboard. The Linux binary is built on Ubuntu 22.04 and targets x86_64 systems with a compatible glibc.

## What's updated in 2.5.2

- Astro static asset serving relies on Werkzeug's safe path joining and returns a controlled 404 for traversal attempts.
- Rust hashlist checkpoints enforce a 10 MiB metadata cap, bounded candidate count/entry/aggregate sizes, and reuse one validated parsed DTO during resume.
- The Rust benchmark endpoint avoids allocating a request-sized vector before validating and adding supported algorithms.
- Rust known-answer protocol values are stored in test fixtures instead of hard-coded in source.
- Tests use precomputed Joomla and NetNTLMv2 vectors and no longer generate DES-based NetNTLMv1 responses.

## Included features

- Bounded candidate verification across the supported Python and Rust format set, including Kerberos etype-23 and WPA PMKID/EAPOL capture formats.
- Salted/adaptive hashlist and brute-force workflows, mixed-format hashlists, asynchronous mutation expansion, and durable same-backend checkpoint resume.
- Astro + React dashboard workspaces for hash analysis, Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks.
- Matching Python/Rust history unlock/lock behavior, explicit plaintext reveal, redacted defaults, and HCPT v1 AES-256-GCM encrypted-audit interoperability.
- Portable smoke verification for wordlists, audit-history continuity, encrypted-history unlock/lock, and Python checkpoint inspect/discard across restart.

## Data, privacy, and compatibility

Python remains the default, feature-complete application. Rust remains experimental and loopback-only; do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping. Python dashboard checkpoints and Rust job checkpoints are separate formats; resume is same-backend only. Recovered plaintext is not saved by default.

Legacy formats such as Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 retain their historical algorithms solely to verify existing records. These compatibility paths must not be used to create new credentials or encrypt new application data.

These are portable console applications, not native desktop GUI installers. The Windows executable is not code-signed. The release is built for Windows x64 and Linux x86_64 only.

To upgrade, stop the running dashboard and replace the extracted application files. Keep the per-user data directory unchanged. To remove the application, delete the extracted folder; audit data and uploaded wordlists remain in the per-user data directory. Verify archives with SHA256SUMS.txt.
