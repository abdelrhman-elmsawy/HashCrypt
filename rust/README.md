# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `target/release/hashcrypt-rs` (`hashcrypt-rs.exe` on Windows).

## Commands

```bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

- `GET /healthz`
- `GET /api/formats`
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

This is an incremental backend, not full Python/Rust parity yet. It supports bounded single-target dictionary checks for the eight explicit fast salted formats (`md5`, `sha1`, `sha256`, and `sha512`, with password+salt or salt+password ordering). The CLI requires `--salt` and stores it in the SQLite `salt_used` audit field; salted formats are intentionally excluded from mixed hashlist mode. It also supports bounded single-target bcrypt dictionary verification in the CLI/library: at most 128 candidates per run, bcrypt cost 4–12, and the `$2a# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `target/release/hashcrypt-rs` (`hashcrypt-rs.exe` on Windows).

## Commands

```bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

- `GET /healthz`
- `GET /api/formats`
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

, `$2b# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `target/release/hashcrypt-rs` (`hashcrypt-rs.exe` on Windows).

## Commands

```bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

- `GET /healthz`
- `GET /api/formats`
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

, `$2x# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `target/release/hashcrypt-rs` (`hashcrypt-rs.exe` on Windows).

## Commands

```bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

- `GET /healthz`
- `GET /api/formats`
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

, and `$2y# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

```bash
cd rust
cargo test --all-targets
cargo build --release
```

The executable is `target/release/hashcrypt-rs` (`hashcrypt-rs.exe` on Windows).

## Commands

```bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

- `GET /healthz`
- `GET /api/formats`
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

 prefixes. Bcrypt is not yet exposed through the Rust API or format catalog. Rust does **not** currently implement sha512crypt, phpass, LM, pause/resume/checkpoint recovery, remote authenticated hosting, or the Python dashboard UI. Brute-force search remains limited to unsalted digest formats. Encrypted audit storage and filtered CSV/JSON history export are compatible with Python, but full feature parity is not complete. Continue using the Python backend for the unsupported features.

The Rust crate is deliberately isolated so adding it does not replace or alter the existing Python engine.
