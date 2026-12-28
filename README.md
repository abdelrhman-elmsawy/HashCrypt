# HashCrypt

**Hash identification and password-auditing toolkit** built primarily with Python, with an experimental native Rust backend. HashCrypt analyzes hash strings, runs bounded dictionary and brute-force candidate searches, supports mixed-algorithm hashlists, provides a command-line interface and an Astro dashboard served by the optional local Flask application, and stores audit records in SQLite.

HashCrypt is designed for coursework, controlled labs, and security assessments that you own or are explicitly authorized to perform. It does not decrypt hashes: it hashes candidate values and compares the resulting digests with the supplied targets.

**Current version: 2.6.0** · Supports Python 3.9–3.13.

[![CI](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abdelrhman-elmsawy/HashCrypt/actions)

> **Authorized-use notice:** HashCrypt is intended for coursework, controlled labs, and security assessments that you own or are explicitly authorized to perform. Do not use it to access accounts, systems, or data without permission. You are responsible for complying with applicable laws and rules.

> **Dashboard preview:** The Astro dashboard is the production interface; the legacy Flask-rendered page remains only as a source fallback when built frontend assets are unavailable.

## Table of Contents

- [Overview](#overview)
- [Changelog](CHANGELOG.md)
- [Features](#features)
- [Supported Algorithms and Formats](#supported-algorithms-and-formats)
- [Requirements](#requirements)
- [Binary Releases](#binary-releases)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Benchmark](#benchmark)
- [Web Dashboard](#web-dashboard)
- [GitHub Pages Website](#github-pages-website)
- [Audit Database](#audit-database)
- [Project Structure](#project-structure)
- [Tests and Continuous Integration](#tests-and-continuous-integration)
- [Current Limitations](#current-limitations)
- [Reference Feature Parity](docs/REFERENCE-PARITY.md)
- [Backend API Contract](docs/API-CONTRACT.md)
- [Security and Privacy](#security-and-privacy)
- [License](#license)

## Overview

HashCrypt is an educational credential-auditing utility organized into four main phases:

1. **Hash identification:** inspects the input length, character set, and recognizable format markers, then returns ranked algorithm candidates.
2. **Candidate search:** compares a target hash against words from a wordlist or candidates generated from a character set.
3. **User interfaces:** exposes the functionality through a terminal CLI and an optional local Astro web dashboard served by Flask.
4. **Audit logging:** records completed sessions and summary statistics in a local SQLite database.

HashCrypt does not decrypt hashes. It hashes candidate values and compares the resulting digest with the supplied target.

## Features

- Hash analysis using digest length, character composition, and format markers.
- Dictionary search using a supplied wordlist.
- One-pass mixed-algorithm hashlist mode in both the CLI and dashboard; each target can declare its own algorithm.
- Brute-force search over a user-defined character set and length range.
- Thread-based brute-force execution and optional process-based execution.
- Optional multiprocessing for dictionary searches with the `-p` flag.
- Eight explicit salted fast-hash formats: MD5, SHA-1, SHA-256, and SHA-512 with password+salt or salt+password ordering, plus generic manual salt handling.
- Live CLI progress, attempt counts, speed, and estimated time remaining.
- Dashboard ETA display and a bounded Auto-fit helper for brute-force ranges.
- Dictionary mutation rules in the dashboard and CLI, with deduplication and a 250,000-candidate ceiling.
- Optional Passlib-backed bcrypt, sha512crypt, phpass, MD5-crypt, SHA-256-crypt, PBKDF2, Django, scrypt, and Argon2 verification, plus built-in Drupal 7, Joomla salted-MD5, ASP.NET Identity V3, NetNTLMv1/NetNTLMv2, WPA PMKID, WPA EAPOL capture verification, and LM support; encoded/slow formats are limited to 128 candidates per run.
- Manual light/dark dashboard theme with remembered local preference.
- Windows one-click dashboard launcher ([Start-HashCrypt.bat](Start-HashCrypt.bat)) included in the portable ZIP.
- Cooperative cancellation using `Ctrl+C` in the CLI or the Stop control in the dashboard.
- Cooperative pause/resume for both single-target and multi-target hashlist dashboard jobs.
- Crash-safe dashboard checkpoints can restore single-target dictionary/brute-force jobs and mixed-format hashlist jobs after restarting the dashboard.
- Hashlist checkpoints verify source-file signatures and recovered candidate indexes on restore; they never store recovered plaintext.
- Dashboard upload controls save bounded UTF-8 wordlists and hashlists in private local storage, with 10 MiB per-file and 100 MiB total caps.
- Server-authoritative hash-format catalog, clear-all audit history, and a packaged Dashboard changelog page.
- CLI CSV/JSON history export with algorithm, status, target substring, and UTC date filters; recovered plaintext remains excluded unless explicitly opted in.
- Configurable planned-candidate budget for CLI and Dashboard searches: default 1,000,000, hard maximum 10,000,000.
- Exact brute-force checkpoint offsets use the dashboard's single-worker execution path to preserve a contiguous, verifiable candidate prefix.
- Astro + React dashboard served locally by Flask, with the legacy Flask-rendered page retained only as a build-less source fallback.
- Bounded candidate verification for all 18 reference-table formats across Python and Rust, including Kerberos etype-23 and WPA PMKID/EAPOL capture formats; encoded/adaptive work remains explicitly capped.
- Rust asynchronous jobs support salted/adaptive hashlist and brute-force workflows, server-side mutation expansion, durable same-backend checkpoints, and exact ordered-candidate resume.
- Astro + React provides the production dashboard workspaces for Python sessions, Rust jobs, wordlists, mutation, audit history, analytics, and benchmarks, with accessible inline confirmation dialogs (`role="alertdialog"`), keyboard, screen-reader, and narrow-screen regression coverage.
- Python and Rust share audit-history unlock/lock contracts and HCPT v1 encrypted-plaintext interoperability; plaintext remains opt-in and hidden by default.
- Rust job-creation endpoints return explicit API-version and backend identity fields; the frontend adapter rejects unsupported or mismatched response envelopes.
- Optional password-protected, single-operator Flask dashboard mode for self-managed hosting. The experimental Rust API remains loopback-only and is not approved for remote deployment.
- SQLite audit history for completed attempts, including successful and unsuccessful results.
- Optional AES-GCM encryption for explicitly retained recovered plaintext, with passphrase-based CLI unlocking and environment-based dashboard unlocking.
- CLI utility for generating reference hashes during testing.
- Local per-algorithm throughput benchmark in the CLI and dashboard using a synthetic sample; results are not persisted.

## Supported Algorithms and Formats

### Built-in candidate-search engine

The built-in engine supports the following digest algorithms. SHA-512/224 and SHA-512/256 are distinct standardized SHA-512 variants, not truncated outputs of ordinary SHA-512.

| Family | Supported algorithms |
|---|---|
| MD5 | MD5 |
| MD4 | Raw MD4 digest |
| Windows credentials | NTLM |
| SHA-1 | SHA-1 |
| RIPEMD | RIPEMD-160 |
| SHA-2 | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 |
| SHA-3 | SHA3-224, SHA3-256, SHA3-384, SHA3-512 |
| BLAKE2 | BLAKE2b, BLAKE2s |
| LM | Legacy LM (16-character half hash or 32-character full hash; optional adaptive extra) |
| Encoded password hashes | MD5-crypt, SHA-256-crypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA1/SHA256, Django SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2 (id/i/d), NetNTLMv1/NetNTLMv2, Kerberos 5 TGS-REP/AS-REP (etype 23), WPA PMKID (22000), WPA EAPOL (22000) |

Raw MD4 hashes the UTF-8 candidate bytes directly. NTLM is a separate construction: it applies MD4 to the password encoded as UTF-16LE. HashCrypt includes a pure-Python MD4 fallback because some OpenSSL builds do not expose MD4 through Python's `hashlib`. RIPEMD-160 is also implemented portably in Python, so its candidate-search engine does not depend on whether the operating system's OpenSSL build exposes it.

### Explicit salted fast-hash formats

Select one of the following formats when the salt placement is known: md5_pass_salt, md5_salt_pass, sha1_pass_salt, sha1_salt_pass, sha256_pass_salt, sha256_salt_pass, sha512_pass_salt, or sha512_salt_pass. Their names define whether the candidate is constructed as password+salt or salt+password. These are raw digest concatenation formats, not the encoded formats used by bcrypt or Unix crypt.

### Encoded password-hash candidate verification

The optional adaptive extra enables Passlib-backed verification for bcrypt, sha512crypt, phpass, MD5-crypt, SHA-256-crypt, PBKDF2-HMAC-SHA1/SHA256/SHA512, Django PBKDF2-SHA1/SHA256 plus Django SHA-1, scrypt, and Argon2 (id/i/d). Drupal 7, Joomla salted MD5, and ASP.NET Identity V3 are verified by the built-in engine. NetNTLMv1 and NetNTLMv2 capture records use dedicated challenge-response verifiers; NetNTLMv1 supports normal and extended-session-security challenges. WPA PMKID records (mode 22000) are verified from 8–63 byte passphrases or raw 64-hex pre-shared keys using the SSID-derived PMK; WPA EAPOL capture records (mode 22000) also have a dedicated bounded candidate verifier. Kerberos 5 TGS-REP and AS-REP etype-23 captures use bounded RC4-HMAC verification with their format-specific key-usage constants. Encoded targets carry their own salt and parameters; do not pass an external --salt. These encoded/slow formats are limited to 128 candidates per run and single-target dictionary checks, not multi-target hashlist runs. Resource caps reject excessive work factors: one million maximum PBKDF2/crypt rounds, scrypt log2 cost 16 / block size 8 / parallelism 2, Argon2 time cost 3 / memory 65,536 KiB / parallelism 4, bcrypt cost 12, and PHPass cost 13.

### Identification only

The identifier also recognizes yescrypt, Apache APR1, SCRAM-SHA-256, MS Cache 2 (DCC2), MySQL 4.1+, and NTLM hash-pair captures. These remain identification-only; recognition does not mean HashCrypt can verify or search candidates for them. The Python `/api/v1/formats` catalog lists them with `mode: identify`, `identifiable: true`, and candidate-search, hash-generation, and hashlist support disabled. Kerberos 5 TGS-REP and AS-REP are supported separately for bounded etype-23 candidate verification. The Rust catalog reports identification support only for raw digest formats. The formats listed in the encoded-hash section above have bounded single-target candidate-verification support.

> Hash identification is heuristic. Different algorithms can produce strings with the same length and character set (for example, MD5 and NTLM are both commonly represented by 32 hexadecimal characters, while SHA-1 and RIPEMD-160 are both 40 hex characters). Scores for length/character-set matches are ranking hints, not calibrated probabilities; complete structural formats receive higher confidence. Use `--algo ripemd160` when a 40-character target is known to be RIPEMD-160.

## Requirements

- Python 3.9 or newer.
- Git (to clone the repository).
- Flask 2.3 or newer only if you want to use the web dashboard.
- The optional `secure` extra installs `cryptography` for AES-GCM encrypted audit plaintext.
- The optional `server` extra installs Waitress for production WSGI hosting.
- The optional `adaptive` extra installs Passlib with bcrypt and Argon2 backends plus PyCryptodome for DES-backed NetNTLMv1 verification; it enables bcrypt, sha512crypt, phpass, MD5-crypt, SHA-256-crypt, PBKDF2, Django password formats, scrypt, Argon2, and LM support. Drupal 7, Joomla salted MD5, and ASP.NET Identity V3 use the built-in verifier.
- Core hashlib-based formats and Joomla salted MD5 do not require Passlib; the optional adaptive extra is required for the Passlib-backed encoded formats and LM.

## Binary Releases

Download the latest portable Windows and Linux builds from the [GitHub Releases page](https://github.com/abdelrhman-elmsawy/HashCrypt/releases/latest).

- **Windows x64:** download and extract the `hashcrypt-*-windows-x64.zip` archive. Double-click `Start-HashCrypt.bat` to start the local dashboard and open your browser automatically, or run `hashcrypt.exe` from PowerShell.
- **Linux x86_64:** download and extract the `hashcrypt-*-linux-x86_64.tar.gz` archive, then run `./hashcrypt` from a terminal. The Linux executable is built on Ubuntu 22.04.
- Both portable builds include the CLI, Flask dashboard, bundled demo wordlist, encrypted-audit support, and adaptive hash verification, and ship with `SHA256SUMS.txt`, `BUILD-PROVENANCE.txt`, and GitHub build-provenance attestations. Python does not need to be installed separately.
- On Windows, `Start-HashCrypt.bat` opens the Dashboard automatically. On Linux, run `./hashcrypt web`, then open `http://127.0.0.1:5000`. The dashboard runs locally; GitHub Pages hosts only the static product and download website.

These are console applications with a browser-based local dashboard, not native desktop GUI installers. The Windows executable is not code-signed, so Windows SmartScreen may show its standard unknown-publisher warning. Linux support targets x86_64 systems with a compatible glibc.

## Installation

### Windows (PowerShell)

```powershell
git clone https://github.com/abdelrhman-elmsawy/HashCrypt.git
cd HashCrypt

py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip

# Core CLI
python -m pip install -e .

# Optional: install Flask for the web dashboard
python -m pip install -e ".[web]"


# Optional: encrypted audit plaintext storage
python -m pip install -e ".[secure]"

# Optional: encoded password hashes and legacy LM formats
python -m pip install -e ".[adaptive]"

# Install dashboard, encryption and adaptive features together
python -m pip install -e ".[web,secure,adaptive]"
```

### Linux / Kali Linux

```bash
git clone https://github.com/abdelrhman-elmsawy/HashCrypt.git
cd HashCrypt

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip

# Core CLI
python -m pip install -e .

# Optional: install Flask for the web dashboard
python -m pip install -e ".[web]"

# Optional: adaptive hash formats
python -m pip install -e ".[adaptive]"
```

After installation, the `hashcrypt` command is available in the active environment. You can also run it from the repository root without installing the console command:

```bash
python -m hashcrypt --help
```

## Experimental Rust backend

A separate native Rust crate provides digest generation, hash identification, bounded dictionary and brute-force searches for supported raw digests, eight explicit salted formats, six adaptive formats, and 17 encoded-format handlers. It also provides mixed-format hashlists, shared SQLite audit writes, filtered CSV/JSON history export, Python-compatible encrypted audit storage, mutation-aware asynchronous jobs, and a loopback-only Axum API. Adaptive and encoded searches are capped at 128 candidates; salted hashlist searches are capped at 128 targets. It does not replace the default Python application.

Install the stable Rust toolchain, then build it from the repository root:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `rust/target/release/hashcrypt-rs` (`.exe` on Windows). Run `hashcrypt-rs --help` for the command list or see [the Rust backend guide](rust/README.md).

The Rust CLI uses the same SQLite table layout as Python and honors `HASHCRYPT_DATA_DIR`. The two engines can read and write the same audit rows. Rust also uses the Python-compatible `HCPT v1` AES-256-GCM envelope (PBKDF2-HMAC-SHA256, 600,000 iterations) for explicitly encrypted recovered values; the cross-language encryption/decryption path is covered by CI. Cleartext retention remains opt-in. The Rust API exposes persisted, versioned job checkpoints and explicit resume endpoints, but live jobs are not automatically restarted after a server restart: the client must retrieve the checkpoint and re-submit the exact original ordered candidate list. Mutation rules are expanded before asynchronous execution, and the checkpoint fingerprint binds the expanded ordered list. Rust supports bounded brute-force for raw digests, eight explicit salted formats, six adaptive formats, and the encoded handlers listed above; adaptive and encoded brute-force runs are capped at 128 candidates. Use the Python application for its full-featured dashboard and automatic dashboard checkpoint restoration.

## Backend setup scripts

The repository includes setup and launch scripts for Windows and Linux. Python remains the default, full-featured application; Rust is an optional experimental API/CLI.

**Windows PowerShell 5.1**

```powershell
.\setup.ps1 -Backend python
.\setup.ps1 -Backend rust
.\setup.ps1 -Backend both
.\serve.ps1 -Backend python
.\serve.ps1 -Backend rust
.\serve.ps1 -Backend both
```

**Linux**

```bash
bash setup.sh python
bash setup.sh rust
bash setup.sh both
bash serve.sh python
bash serve.sh rust
bash serve.sh both
```

The `both` mode runs the Python dashboard at `http://127.0.0.1:5000` and the Rust API at `http://127.0.0.1:5001`. The Rust API only accepts loopback binds until authenticated remote access is implemented. Setup uses a project-local `.venv` and Rust release build; it does not change your system Python installation. The uninstall scripts remove only local build artifacts and explicitly leave databases, uploads, and checkpoints untouched.

## Quick Start

### 1. Generate reference hashes

Use this command to generate hashes for controlled tests:

```bash
hashcrypt gen dragon --algorithms md5 md4 ntlm sha256
```

### 2. Identify a hash

```bash
hashcrypt identify 8621ffdbc5698829397d97767ac13db3
```

The identifier reports the input length, character set, ranked candidates, and whether a candidate can be handled by the built-in engine.

### 3. Run a dictionary search

HashCrypt automatically uses its small bundled demo wordlist when you do not specify one. This works both from a source checkout and after installing the package:

```bash
hashcrypt crack 8621ffdbc5698829397d97767ac13db3 \
  --algo md5 \
  --threads 4
```

You can override the bundled list with `-w` / `--wordlist`. Large wordlists are not included; for example, a locally installed Kali wordlist can be supplied by its local path.

### 4. Run a brute-force search

The following example searches strings of length 1 to 3 formed from the characters `a`, `b`, `c`, `x`, `y`, and `z`:

```bash
hashcrypt crack <TARGET_SHA256> \
  --algo sha256 \
  --brute abcxyz \
  --lengths 1 3 \
  --threads 4
```

Replace `<TARGET_SHA256>` with a SHA-256 hash generated for a test value in the allowed candidate space. HashCrypt refuses plans above the configured `--max-candidates` budget (default 1,000,000; hard maximum 10,000,000). The total keyspace is:

\[
N = \sum_{k=m}^{n} |C|^k
\]

where `C` is the character set and `m` / `n` are the minimum and maximum candidate lengths.

### 5. Use multiprocessing

Add `-p` / `--processes` to use worker processes instead of the default execution mode:

```bash
hashcrypt crack <TARGET_HASH> \
  --algo md5 \
  --threads 4 \
  --processes
```

### 6. Apply a simple prefix or suffix salt

HashCrypt can prepend or append a supplied salt to each candidate:

```bash
hashcrypt crack <TARGET_HASH> \
  --algo sha256 \
  --salt 2024 \
  --salt-pos prepend
```

For standardized concatenation formats, select an explicit algorithm name such as `sha256_pass_salt` or `sha256_salt_pass`; the selected format enforces the correct order. Encoded formats such as bcrypt, sha512crypt, phpass, MD5-crypt, SHA-256-crypt, PBKDF2, and Django hashes embed their salt and parameters in the target and use the optional adaptive verifier.

### 7. Search multiple hashes in one pass

Prepare a text file with one algorithm-qualified target per line (blank lines and lines beginning with `#` are ignored):

```text
md5:d41d8cd98f00b204e9800998ecf8427e
sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
ntlm:31d6cfe0d16ae931b73c59d7e0c089c0
```

Run mixed mode without a fallback, or use `--algo` for a legacy file containing bare hashes:

```bash
hashcrypt hashlist targets.txt -w wordlist.txt
hashcrypt hashlist sha256-targets.txt -w wordlist.txt --algo sha256
```

Hashlist mode accepts `algorithm:hash` lines for mixed MD5, MD4, NTLM, LM, SHA, SHA-3, BLAKE2, and RIPEMD-160 targets. Bare hashes remain supported when one fallback algorithm is supplied with `--algo`. Each candidate is counted once across the shared pass, and each target receives its own algorithm-specific audit record. The legacy single-algorithm mode also supports the salted fast-hash formats. Mixed mode excludes salted and adaptive bcrypt/sha512crypt/phpass targets; audit those with the single-algorithm workflow. Files are limited to 10 MiB and 100,000 unique targets; LM searches retain the 128-candidate safety cap. Plaintext remains excluded unless `--store-plaintext` is explicitly supplied.

### 8. Review audit history and statistics

```bash
hashcrypt history
hashcrypt history --found-only --limit 10
hashcrypt stats
hashcrypt export --format csv --output audit.csv
hashcrypt export --format json --output audit.json
```

The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters. Recovered plaintext is excluded by default; use `--include-plaintext` only when the export is intended to contain sensitive values, or `--decrypt-plaintext` to unlock encrypted values interactively.

### 9. Launch the web dashboard

Install the optional web dependency first, then run:

```bash
hashcrypt web --host 127.0.0.1 --port 5000
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

## CLI Reference

| Command | Description |
|---|---|
| `hashcrypt --help` | Show general help. |
| `hashcrypt --version` | Print the installed version. |
| `hashcrypt identify <HASH>` | Analyze a hash string. |
| `hashcrypt gen <WORD>` | Generate reference hashes for a word. |
| `hashcrypt crack <HASH>` | Run a dictionary search, brute-force search, or both. |
| `hashcrypt hashlist FILE -w WORDLIST [--algo ALGO]` | Search a mixed algorithm-qualified target list in one shared dictionary pass; `--algo` is the fallback for bare hashes. |
| `hashcrypt history` | Display recent audit records. |
| `hashcrypt export --format csv --output audit.csv` | Export all filtered audit records as CSV or JSON. Plaintext is omitted unless explicitly requested. |
| `hashcrypt history --decrypt-plaintext` | Prompt for a passphrase and display encrypted recovered plaintext. |
| `hashcrypt stats` | Display aggregate audit statistics. |
| `hashcrypt benchmark` | Measure local per-algorithm throughput. |
| `hashcrypt web` | Start the optional Flask dashboard. |

### Common `crack` options

| Option | Description |
|---|---|
| `-w`, `--wordlist PATH` | Path to a dictionary file. |
| `-a`, `--algo NAME` | Force a specific supported algorithm. |
| `-b`, `--brute CHARSET` | Enable brute-force search with the supplied characters. |
| `-l`, `--lengths MIN MAX` | Minimum and maximum candidate lengths (default: `1 6`). |
| `-t`, `--threads N` | Number of worker threads or processes (default: `4`). |
| `--max-candidates N` | Bound the planned work across algorithm passes (default: `1,000,000`; hard maximum: `10,000,000`). |
| `-p`, `--processes` | Use multiprocessing. |
| `--salt VALUE` | Prepend or append a salt to each candidate. |
| `--salt-pos append\|prepend` | Choose where the salt is added (default: `append`). |
| `--db PATH` | Select the SQLite audit database path. |
| `--no-log` | Do not write the session to the audit database. |
| `--store-plaintext` | Explicitly store recovered plaintext in the audit database (sensitive; off by default). |
| `--encrypt-plaintext` | Encrypt recovered plaintext at rest using an AES-GCM passphrase (off by default). |
| `--note TEXT` | Attach a note to the audit record. |

For complete options, run:

```bash
hashcrypt crack --help
hashcrypt history --help
hashcrypt web --help
```

## Dictionary Mutation Rules

The `crack` command can expand a wordlist with bounded transformations:

```bash
hashcrypt crack HASH -w wordlist.txt --rules capitalize upper leetspeak
hashcrypt crack HASH -w wordlist.txt --rules append-digits append-years
```

Available rules: `capitalize`, `upper`, `lower`, `leetspeak`, `append-digits` (suffixes 0–99), `append-years` (2000–2030), and `all`. Original entries are retained, duplicates are removed in first-seen order, and expansion is capped at 250,000 candidates to limit memory use. If the cap is exceeded, HashCrypt stops with a clear error; use fewer rules or a smaller wordlist.

## Benchmark

Run a short local throughput measurement for every supported engine:

```bash
hashcrypt benchmark --seconds 1
```

Select specific algorithms with `--algorithms md5 sha256 ntlm`. Duration is measured separately for each algorithm and must be between 0.01 and 60 seconds. The benchmark uses a fixed synthetic input, does not process target hashes or wordlists, and does not create audit records. Results depend on the machine and runtime; they are informational, not guaranteed cracking speeds.

The local dashboard also includes a **Run benchmark** panel. Choose a bounded duration (0.05–0.5 seconds per algorithm) and run the synthetic benchmark from the browser. The dashboard endpoint accepts at most eight selected algorithms per request, requires loopback access in local mode or authenticated same-origin HTTPS requests in protected remote mode, and never writes benchmark results to the audit database.

## Web Dashboard

The optional Flask dashboard provides:

- Hash identification preview.
- Dictionary and brute-force configuration.
- Worker-count configuration.
- Single-target or multi-target Hashlist mode from the same workspace.
- Explicit salted-format selection and dictionary mutation rules.
- Live status, progress, attempt rate, and estimated time remaining.
- A Stop control for a running job.
- Recovered-result display and local audit-history view.
- Server-authoritative format catalog through `GET /api/formats`; the dashboard uses it to populate algorithm selectors.
- Clear-all audit history control; it refuses to run while a job is active and clears cached wordlist statistics with the audit rows.
- Pre-flight brute-force keyspace estimate, including multi-algorithm auto-mode passes, large-search warnings, and a bounded Auto-fit action that selects a range under the 10-million-candidate budget.
- Automatic local checkpoint saves during active searches, with a Resume saved checkpoint control after restarting the dashboard.
- Checkpoint validation refuses to resume if the referenced wordlist has been removed or changed.
- All-time audit-pass totals, recovered count, success rate, and total candidate attempts.
- Per-algorithm audit comparisons, including pass outcomes, attempts, average elapsed time, and average hash rate.
- Gap-filled daily audit activity trend with selectable 7, 30, or 90-day UTC periods.
- Audit-history search by a partial target hash, with algorithm, recovered/failed, and inclusive UTC date filters.
- Latest 25 matching audit passes in the dashboard, with CSV and JSON exports containing every matching row.
- CSV spreadsheet-formula protection and private, non-cacheable export responses.
- Responsive workspace layout with dark and light themes; theme preference is remembered locally.
- Bounded single-target verification for bcrypt, sha512crypt, phpass, MD5-crypt, SHA-256-crypt, PBKDF2-HMAC variants, Django PBKDF2/SHA-1, and Joomla salted MD5; encoded/slow searches are capped at 128 candidates.
- Accessible progress and status announcements, keyboard-visible focus states, and reduced-motion support.
- Clipboard feedback that confirms success only after the browser reports a completed copy.

When auto mode evaluates an ambiguous 32-character hexadecimal digest, the dashboard tries MD5, NTLM, and raw MD4 in sequence. LM remains explicitly selectable for known legacy LM targets; it is not included in the automatic 32-character pass to keep default runs fast. Progress totals and the local audit history include every attempted algorithm pass.

The dashboard handles one job at a time and is designed for one trusted operator; it does not provide multi-user accounts or tenant isolation. By default, `hashcrypt web` remains unauthenticated and bound to localhost. The optional protected deployment mode adds HTTP Basic Authentication, an exact host allowlist, HTTPS-only same-origin mutations, and private non-cacheable responses. Keep remote access restricted to trusted operators; do not expose unauthenticated job-submission or cracking endpoints to the public internet. The local launcher keeps Flask debug mode and the reloader disabled.

Dashboard wordlist selections are matched against a server-built index of regular files found directly inside trusted directories; submitted text is never used to construct or open a filesystem path. Local mode indexes the current user's home directory, the process working directory, HashCrypt's data directory, and the bundled wordlist directory. Protected remote mode excludes the host home and working directories; it indexes the configured data directory, bundled data, and additional trusted directories listed in `HASHCRYPT_WEB_WORDLIST_DIRS`. Place wordlist files directly inside those directories, or add the specific subdirectory as another trusted root. Separate multiple directories with the platform path separator (semicolon on Windows, colon on Linux/macOS). Ambiguous bare filenames are rejected; use the full path when two trusted directories contain the same filename. Symbolic links are not followed.

## GitHub Pages Website

The public static website is published from `docs/site` at [https://abdelrhman-elmsawy.github.io/HashCrypt/](https://abdelrhman-elmsawy.github.io/HashCrypt/). It provides project information and download links that are populated from the latest GitHub Release.

**GitHub Pages does not run the Python/Flask application, cracking engine, SQLite database, or background jobs.** The full dashboard is included in the Windows and Linux portable applications and runs locally at `http://127.0.0.1:5000`. The website is a static download and documentation portal only.

The Pages deployment workflow is `.github/workflows/pages.yml`. For the first deployment, set the repository's Pages source to **GitHub Actions** in Settings → Pages. Subsequent changes to `docs/site` on `main` deploy automatically. To publish downloadable binaries, create a GitHub Release from the matching version tag (for example `v2.4.0`); the existing release workflow builds the Windows/Linux archives and attaches their SHA-256 checksums.

## Audit Database

By default, HashCrypt stores its SQLite audit database in a per-user data directory so an installed package does not need write access to its installation folder:

| Platform | Default directory |
|---|---|
| Windows | `%LOCALAPPDATA%\\HashCrypt` (or `%APPDATA%\\HashCrypt` if Local AppData is unavailable) |
| macOS | `~/Library/Application Support/HashCrypt` |
| Linux / other Unix | `$XDG_DATA_HOME/hashcrypt`, or `~/.local/share/hashcrypt` |

Set `HASHCRYPT_DATA_DIR` to use a custom directory. An existing checkout database at `data/audit_log.db` is kept as the active database for backward compatibility; it is not automatically moved or copied. You can also select a database explicitly with the CLI `--db PATH` option.

When an ambiguous 32-character hexadecimal hash is tested against multiple compatible algorithms, each completed algorithm pass is stored as its own audit row. CLI and dashboard summaries aggregate attempts, candidate counts, and elapsed time across all passes in that run.

The audit data includes fields such as:

- Timestamp, algorithm, target hash, and search method.
- Whether a match was found. Recovered plaintext is not stored by default.
- Attempts, candidate count, elapsed time, and hash rate.
- Worker count, execution engine, and wordlist path.
- Optional salt and user note.

The database is created automatically when an audit pass is logged. In auto mode, a single user-requested run may produce one audit row for each algorithm/search pass. Recovered plaintext is kept in memory during the active run but is omitted from the audit database by default.

For a controlled lab that needs to retain recovered values, install the optional encryption support with `python -m pip install -e ".[secure]"` and use `--encrypt-plaintext` with `hashcrypt crack` or `hashcrypt hashlist`. HashCrypt prompts for a passphrase twice (or reads `HASHCRYPT_ENCRYPTION_PASSPHRASE` from the process environment), requires at least 12 characters, and encrypts each value using AES-256-GCM with a fresh random nonce and salt. The key is derived with PBKDF2-HMAC-SHA256 (600,000 iterations); the encrypted record is authenticated against its algorithm and target hash. The passphrase is never written to SQLite.

Use `hashcrypt history --decrypt-plaintext` to unlock encrypted values in CLI history. For the dashboard and exports, set `HASHCRYPT_ENCRYPTION_PASSPHRASE` before starting HashCrypt; without it, encrypted values remain hidden and the history shows `[encrypted]`. Losing the passphrase means the encrypted plaintext cannot be recovered. Existing database rows are not retroactively encrypted or modified.

The older `--store-plaintext` flag remains available for explicit unencrypted storage and is mutually exclusive with `--encrypt-plaintext`; treat such a database as highly sensitive. Encryption applies to recovered plaintext values only, not to target hashes, notes, wordlist paths, or other audit metadata. The database is intentionally excluded from version control.

The dashboard history can be filtered by algorithm, result, a partial target hash, and an inclusive UTC date range. The table displays the newest 25 matches; **Export CSV** downloads every row matching the active filters. The export contains all audit columns, including plaintext only when it was explicitly stored, and should be handled as sensitive local audit data.

## Project Structure

```text
HashCrypt/
├── .github/
│   └── workflows/
│       ├── ci.yml              # GitHub Actions test workflow
│       ├── pages.yml           # GitHub Pages deployment
│       └── release-build.yml   # Windows/Linux portable builds
├── data/
│   └── .gitkeep                # Keeps the runtime data directory in Git
├── docs/
│   ├── dashboard.png           # Web dashboard screenshot
│   └── site/                   # Static GitHub Pages download website
├── Start-HashCrypt.bat         # One-click Windows local-dashboard launcher
├── packaging/
│   └── smoke_test_bundle.py    # Portable binary smoke tests
├── hashcrypt/
│   ├── __init__.py             # Package metadata and version
│   ├── __main__.py             # Enables: python -m hashcrypt
│   ├── cli.py                  # Command-line interface
│   ├── identifier.py           # Hash structure and format identification
│   ├── cracker.py              # Dictionary, salted and adaptive hash engines
│   ├── hashlist.py             # One-pass single- and mixed-algorithm hashlist search
│   ├── mutations.py            # Bounded dictionary candidate mutations
│   ├── storage.py              # SQLite audit logging and statistics
│   ├── webapp.py               # Optional Flask application
│   ├── data/
│   │   └── common_passwords.txt # Bundled demonstration wordlist
│   └── templates/
│       └── index.html          # Dashboard frontend
├── tests/
│   └── run_tests.py            # Self-test suite
├── wordlists/
│   └── common_passwords.txt   # Small demonstration wordlist
├── .gitignore
├── LICENSE
├── README.md
├── pyproject.toml              # Packaging and console entry point
└── requirements.txt            # Optional web dependency reference
```

## Tests and Continuous Integration

Run the self-test suite from the repository root:

```bash
python tests/run_tests.py
```

The tests cover hash identification, supported dictionary and brute-force paths, multiprocessing, salt handling, mixed-algorithm one-pass hashlist mode, NTLM/MD4 fallback reference vectors, and SQLite audit storage.

The GitHub Actions workflow is configured to test the supported Python matrix (3.9 through 3.13). A green workflow indicates that the automated checks completed successfully for the configured environments. See the [latest GitHub Actions runs](https://github.com/abdelrhman-elmsawy/HashCrypt/actions) for live status and job logs.

## Current Limitations

For a feature-by-feature comparison with the reference Hash-Cracker project, including the remaining Python/Rust and dashboard gaps, see the [Reference Feature Parity review](docs/REFERENCE-PARITY.md).


- Hash identification produces ranked candidates; length and character format alone cannot prove which algorithm generated a hash.
- Yescrypt remains identification-only. Kerberos 5 TGS-REP/AS-REP etype-23 captures now have bounded candidate verification. MD5-crypt, SHA-256-crypt, PBKDF2-HMAC variants, Django PBKDF2/SHA-1, Drupal 7, Joomla salted MD5, ASP.NET Identity V3, scrypt, Argon2, NetNTLMv1/NetNTLMv2, WPA PMKID, and WPA EAPOL now have bounded single-target candidate verification. Passlib-backed formats require the optional adaptive extra.
- Dictionary files are loaded into memory and de-duplicated before searching. Very large wordlists may require substantial RAM.
- In the current implementation, dictionary mode uses multiprocessing when `-p` is supplied; without `-p`, it processes its chunks sequentially. Brute-force mode uses threads by default and can use processes with `-p`.
- The default full-featured CLI and dashboard still use the Python engine. A separate experimental Rust crate is available under `rust/`, and it now interoperates with Python's HCPT v1 AES-256-GCM encrypted-audit envelope, but it does not yet have full feature parity. Performance varies by algorithm, machine, and execution mode; no fixed figure is guaranteed.
- GPU acceleration is not implemented.

## Security and Privacy

- Only test hashes you own or are authorized to assess.
- Keep wordlists and audit databases out of public repositories unless you have verified that they contain no sensitive or restricted data.
- Recovered plaintext is kept in memory during the active session and is not written to the audit database unless `--store-plaintext` is explicitly enabled. Treat any database created with that option as sensitive.
- The default dashboard launcher has no authentication and must stay local-only. The GitHub Pages website is static and does not expose the Flask API or run hash-search jobs. Do not expose the local dashboard directly to the public internet.
- Do not use HashCrypt as a password-storage system. For application password storage, use a dedicated password-hashing scheme such as Argon2id, scrypt, or bcrypt with appropriate parameters.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for the full text.


## Project provenance and attribution

This repository continues development of the original HashCrypt project with permission. The current copyright notice is maintained in `LICENSE`, and subsequent development and maintenance of this repository are led by Abdelrhman Elmsawy.
