# HashCrypt Rust engine

This crate is an **experimental, separately built Rust backend** for HashCrypt. It is not yet a replacement for the Python CLI/dashboard and is not selected by the Python launcher.

## Build

Install the stable Rust toolchain, then run:

\`\`\`bash
cd rust
cargo test --all-targets
cargo build --release
\`\`\`

The executable is \`target/release/hashcrypt-rs\` (\`hashcrypt-rs.exe\` on Windows).

## Commands

\`\`\`bash
hashcrypt-rs formats
hashcrypt-rs hash --algo sha256 password
hashcrypt-rs identify 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs serve --bind 127.0.0.1:5001
\`\`\`

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors \`HASHCRYPT_DATA_DIR\` and uses \`audit_log.db\` within that directory. The explicit \`--db\` option is available for CLI audit commands.

The Rust API currently exposes:

- \`GET /healthz\`
- \`GET /api/formats\`
- \`POST /api/hash\` with JSON \`{"algorithm":"sha256","value":"password"}\`
- \`POST /api/identify\` with JSON \`{"value":"..."}\`

The API intentionally refuses non-loopback bind addresses until a remote authentication layer is implemented.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

This is an incremental backend, not full Python/Rust parity yet. It does **not** currently implement adaptive bcrypt/sha512crypt/phpass, LM, external-salt formats, brute-force search, pause/resume/checkpoint recovery, Python-compatible AES-GCM plaintext encryption/decryption, remote authenticated hosting, or the Python dashboard UI. Plaintext is not written to shared audit records by the Rust CLI. Continue using the Python backend for those features.

The Rust crate is deliberately isolated so adding it does not replace or alter the existing Python engine.
