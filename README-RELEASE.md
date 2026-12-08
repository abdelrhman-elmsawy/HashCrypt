# HashCrypt 2.4.0 — Portable Builds

This archive contains the HashCrypt Python command-line application and its local browser dashboard. Both portable builds include the optional Passlib-backed adaptive hash handlers and the bundled runtime dependencies.

## Windows x64

**Easy start:** double-click `Start-HashCrypt.bat`. It starts the local dashboard in a separate server window, waits until the service is ready, and opens your browser at http://127.0.0.1:5000. Keep the **HashCrypt Dashboard Server** window open while you use the dashboard.

Manual PowerShell alternative:

```powershell
.\hashcrypt.exe --version
.\hashcrypt.exe --help
.\hashcrypt.exe web
```

Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the server window to stop the dashboard.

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

## New in 2.4

- Experimental native Rust crate with digest generation, hash identification, bounded dictionary and brute-force searches, mixed-format hashlists, a CLI, and a loopback-only Axum API. The Python application remains the default full-featured backend.
- Shared SQLite audit storage and Python-compatible encrypted-audit interoperability between the Python and Rust engines.
- Rust CLI support for filtered CSV/JSON history export and transactional clear-history operations.
- Python CLI CSV/JSON audit-history export with algorithm, status, target-substring, and UTC date filters; recovered plaintext is excluded by default.
- Dashboard hashlist pause/resume and restart-safe checkpoints, including validation of source-file signatures and recovered candidate indexes.
- Server-authoritative format catalog, bounded private wordlist/hashlist uploads, transactional audit-history clearing, and packaged Dashboard changelog.
- Configurable candidate budgets, with a default of 1,000,000 planned candidates and a hard maximum of 10,000,000.
- Improved responsive Dashboard layouts, light-theme contrast, safe session-state handling, and serialized job controls.
- Cross-platform setup, serve, and uninstall scripts for Python, Rust, or both backends.

## Data and privacy

HashCrypt stores its SQLite audit database and dashboard checkpoint in the current user's application-data directory by default. Set `HASHCRYPT_DATA_DIR` before launching the program to select another directory.

The local dashboard binds only to loopback by default. Do not expose it directly to the network. The public GitHub Pages website is a static download portal. It does not host the Python/Flask backend or run search jobs; the dashboard runs locally from the downloaded application.

Recovered plaintext is not saved by default. Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.

## Notes

- These are portable console applications, not native desktop GUI installers. There is no system-wide installer or uninstaller.
- To upgrade, stop the running dashboard and replace the extracted application files with the files from the newer archive. Keep the per-user data directory unchanged; HashCrypt will reuse its audit database and checkpoint files.
- To remove the application, delete the extracted application folder. This intentionally does not delete audit data or uploaded wordlists. Remove the per-user data directory separately only if you explicitly want to erase that data, and back it up first if it matters.
- On Windows, the default data directory is `%LOCALAPPDATA%\HashCrypt`. On Linux, it is `$XDG_DATA_HOME/hashcrypt` or `~/.local/share/hashcrypt`. `HASHCRYPT_DATA_DIR` overrides either location.
- The Windows executable is not code-signed. Windows SmartScreen may show an unknown-publisher warning.
- The release is built for Windows x64 and Linux x86_64. Other architectures and macOS are not included in this release.
- Verify downloaded release archives with the `SHA256SUMS.txt` file attached to the GitHub Release.
