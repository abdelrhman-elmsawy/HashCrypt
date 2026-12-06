# HashCrypt 2.2.1

HashCrypt 2.2.1 is the first published portable release for Windows x64 and Linux x86_64.

## Downloads

- **Windows x64:** `hashcrypt-2.2.1-windows-x64.zip` — portable `hashcrypt.exe`, local dashboard, demo wordlist, README, and license.
- **Linux x86_64:** `hashcrypt-2.2.1-linux-x86_64.tar.gz` — portable `hashcrypt` executable, local dashboard, demo wordlist, README, and license.
- **SHA-256:** `SHA256SUMS.txt` verifies both archives.

## Included

- Hash identification and authorized dictionary/brute-force audit workflows.
- CLI and local Flask dashboard.
- SQLite audit history and crash-safe local checkpoints.
- Optional encrypted audit plaintext support.
- Multiprocessing support in the packaged executables.

## Security and quality

- Resolved all 13 CodeQL code-scanning alerts reported during the 2.2.1 release preparation.
- CI tests pass across Python 3.9–3.13, including Windows compatibility jobs.
- Packaged builds are smoke-tested for version output, hash identification, multiprocessing, and local dashboard startup.

## Important notes

- These are portable console applications, not native desktop GUI installers.
- Windows x64 executable is not code-signed; Windows SmartScreen may show an unknown-publisher warning.
- Linux executable is built on Ubuntu 22.04 and targets x86_64 systems with compatible glibc.
- The dashboard in each application binds to localhost by default. GitHub Pages is a separate static download website and does not run the Python backend.
- Recovered plaintext is not retained in audit history by default.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
