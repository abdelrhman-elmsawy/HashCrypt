# HashCrypt 2.5.0 — Portable Builds

This archive contains the HashCrypt Python command-line application and its local Astro browser dashboard. Both portable builds include the optional Passlib-backed adaptive hash handlers and bundled runtime dependencies.

## Windows x64

**Easy start:** double-click `Start-HashCrypt.bat`. It starts the local dashboard in a separate server window, waits until the service is ready, and opens your browser at http://127.0.0.1:5000. Keep the **HashCrypt Dashboard Server** window open while you use the dashboard.

Manual PowerShell alternative:

```powershell
.\hashcrypt.exe --version
.\hashcrypt.exe --help
.\hashcrypt.exe web
```

## Linux x86_64

Open a terminal in the extracted folder:

```bash
chmod +x ./hashcrypt
./hashcrypt --version
./hashcrypt --help
./hashcrypt web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop the dashboard.

The Linux binary is built on Ubuntu 22.04. It targets x86_64 Linux systems with a compatible glibc.

## New in 2.5.0

- Candidate verification now covers all 18 formats in the reference format table in Python and Rust, with bounded inputs and format-specific work-factor/candidate ceilings.
- Rust supports bounded salted and adaptive hashlist/brute-force workflows, mixed-format hash lists, server-side mutation expansion inside asynchronous jobs, and durable checkpoint/resume using the exact original ordered candidates.
- The Astro + React dashboard is the production UI for hash analysis, Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks. The legacy Flask-rendered dashboard remains only as a source fallback.
- Python and Rust expose matching history unlock/lock behavior, explicit plaintext reveal, redacted defaults, and compatible HCPT v1 AES-256-GCM encrypted-audit storage.
- The portable smoke suite verifies saved wordlist upload/list/read/delete, external data-directory persistence across process restarts, audit-history continuity, encrypted-history unlock/lock, and Python checkpoint inspect/discard.
- Rust checkpoint read and resume responses carry explicit API-version and backend identity fields; adapters reject unsupported versions or backend mismatches.

## Data and privacy

HashCrypt stores its SQLite audit database and dashboard checkpoint in the current user's application-data directory by default. Set `HASHCRYPT_DATA_DIR` before launching the program to select another directory.

The Python dashboard binds to loopback by default. The experimental Rust API is also loopback-only. Do not expose the Rust API through a public interface, reverse proxy, tunnel, or network port mapping. The optional protected Flask dashboard mode is a separate single-operator deployment feature and must be configured exactly as documented.

Recovered plaintext is not saved by default. Encrypted retention and history reveal require explicit user action and a valid unlock session. Python dashboard checkpoints and Rust job checkpoints are separate formats; resume is same-backend only and requires the original candidate source/order. Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.

## Notes

- These are portable console applications, not native desktop GUI installers. There is no system-wide installer or uninstaller.
- To upgrade, stop the running dashboard and replace the extracted application files with the files from the newer archive. Keep the per-user data directory unchanged; HashCrypt will reuse its audit database and checkpoint files.
- To remove the application, delete the extracted application folder. This intentionally does not delete audit data or uploaded wordlists. Remove the per-user data directory separately only if you explicitly want to erase that data, and back it up first if it matters.
- On Windows, the default data directory is `%LOCALAPPDATA%\HashCrypt`. On Linux, it is `$XDG_DATA_HOME/hashcrypt` or `~/.local/share/hashcrypt`. `HASHCRYPT_DATA_DIR` overrides either location.
- The Windows executable is not code-signed. Windows SmartScreen may show an unknown-publisher warning.
- The release is built for Windows x64 and Linux x86_64. Other architectures and macOS are not included in this release.
- Verify downloaded release archives with the `SHA256SUMS.txt` file attached to the GitHub Release.
