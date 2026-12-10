# HashCrypt 2.5.1 — Portable Builds

This patch release contains the HashCrypt Python command-line application and its local Astro browser dashboard for Windows x64 and Linux x86_64. It preserves the 2.5.0 feature set and tightens the experimental Rust API v1 job-creation contract.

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

## What's updated in 2.5.1

- Rust POST /api/v1/jobs and POST /api/v1/jobs/hashlist now return api_version 1 and backend rust with the flattened job fields.
- Both distributed backend-adapter copies validate the API version and backend identity before accepting newly created jobs.
- Adapter tests reject wrong-version and wrong-backend responses; Rust route tests and Astro desktop/mobile fixtures verify the same contract.

## Included 2.5.0 features

- Bounded candidate verification for all 18 reference-table formats across Python and Rust, including Kerberos etype-23 and WPA PMKID/EAPOL capture formats.
- Rust salted/adaptive hashlist and brute-force workflows, mixed-format hashlists, asynchronous mutation expansion, and durable same-backend checkpoint resume with exact original candidate ordering.
- Astro + React production dashboard workspaces for hash analysis, Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks.
- Matching Python/Rust history unlock/lock behavior, explicit plaintext reveal, redacted defaults, and HCPT v1 AES-256-GCM encrypted-audit interoperability.
- Portable smoke verification for wordlist and audit-history continuity, encrypted-history unlock/lock, and Python checkpoint inspect/discard across restart.

## Data, privacy, and compatibility

Python remains the default, feature-complete application. Rust remains experimental and loopback-only; do not expose its API through a public interface, reverse proxy, tunnel, or network port mapping. Python dashboard checkpoints and Rust job checkpoints are separate formats; resume is same-backend only. Recovered plaintext is not saved by default.

These are portable console applications, not native desktop GUI installers. The Windows executable is not code-signed. The release is built for Windows x64 and Linux x86_64 only.

To upgrade, stop the running dashboard and replace the extracted application files. Keep the per-user data directory unchanged. To remove the application, delete the extracted folder; audit data and uploaded wordlists remain in the per-user data directory. Verify archives with SHA256SUMS.txt.
