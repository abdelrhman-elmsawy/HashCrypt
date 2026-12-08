# HashCrypt 2.3.0

HashCrypt 2.3.0 is a feature release for Windows x64 and Linux x86_64.

## Downloads

- **Windows x64:** `hashcrypt-2.3.0-windows-x64.zip` — portable `hashcrypt.exe`, `Start-HashCrypt.bat`, local dashboard, demo wordlist, README, and license.
- **Linux x86_64:** `hashcrypt-2.3.0-linux-x86_64.tar.gz` — portable `hashcrypt` executable, local dashboard, demo wordlist, README, and license.
- **SHA-256:** `SHA256SUMS.txt` verifies both archives.
- **Build provenance:** `BUILD-PROVENANCE.txt` records the source commit, package version, and GitHub Actions workflow run used to produce the release assets.

## New features

- One-pass Hashlist mode is now available in the local Dashboard as well as the CLI.
- Eight explicit salted fast-hash formats cover MD5, SHA-1, SHA-256, and SHA-512 using password+salt or salt+password order.
- Optional Passlib-backed bcrypt, sha512crypt, and phpass verification, plus LM full and half hashes.
- Work-factor validation rejects excessive bcrypt, sha512crypt, and phpass costs. Slow formats are limited to 128 candidates per run.
- Dashboard ETA, bounded brute-force Auto-fit, mutation rule selection, and a remembered light/dark theme.
- Windows one-click startup: double-click `Start-HashCrypt.bat` to launch the local Dashboard and browser.
- Expanded structural hash-format identification for yescrypt, PBKDF2/Django, Drupal 7, Joomla, ASP.NET Identity V3, scrypt, Argon2 variants, NetNTLM, Kerberos 5, and WPA/WPA2 captures. These additions are identification-only and do not imply candidate-search support.

## Security and quality

- The Dashboard keeps wordlist and hashlist file access inside server-indexed trusted directories.
- Audit plaintext remains excluded unless explicitly enabled; hashlist entries are recorded as individual audit rows.
- CI tests cover salted, LM, adaptive and hashlist paths across Python 3.9–3.13 and Windows compatibility jobs.
- Portable builds are smoke-tested for version output, identification, multiprocessing, adaptive bcrypt, launcher behavior, Dashboard health/assets, and first-run audit database creation.
- The Windows and Linux archives are downloaded, extracted, and re-tested on fresh runners; the audit database is verified to live outside the application folder and remain present after the Dashboard stops.
- SHA-256 checksums are generated from the final distributable archives and verified before publication. A provenance manifest records the exact source commit and build workflow run.
- Automated release metadata validation checks the Python version across package and release documentation files, and validates Rust/frontend package SemVer independently.
- Portable upgrade/removal behavior is documented in the included README: replace application files to upgrade, and remove the extracted folder to uninstall while retaining per-user audit data unless the user separately deletes it.

## Important notes

- These are portable console applications, not native desktop GUI installers.
- Windows x64 executable is not code-signed; Windows SmartScreen may show an unknown-publisher warning.
- Linux executable is built on Ubuntu 22.04 and targets x86_64 systems with compatible glibc.
- The Dashboard in each application binds to localhost by default. GitHub Pages is a separate static download website and does not run the Python backend.
- This release includes the Python candidate-search backend; a Rust backend and GPU acceleration are not included.
- Recovered plaintext is not retained in audit history by default.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
