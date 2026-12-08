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
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt --rules capitalize,leetspeak,append-digits
hashcrypt-rs crack <HASH> --algo sha256 --wordlist words.txt --rules all
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <BCRYPT_HASH> --algo bcrypt --wordlist small-words.txt
hashcrypt-rs crack <SHA512CRYPT_HASH> --algo sha512crypt --wordlist small-words.txt
hashcrypt-rs crack <PHPASS_HASH> --algo phpass --wordlist small-words.txt
hashcrypt-rs crack <LM_HASH> --algo lm --wordlist small-words.txt
hashcrypt-rs crack <BCRYPT_HASH> --algo bcrypt --brute ab --lengths 1 2 --max-candidates 6
hashcrypt-rs crack <SHA512CRYPT_HASH> --algo sha512crypt --brute ab --lengths 1 2 --max-candidates 6
hashcrypt-rs crack <HASH> --algo sha256 --brute abc --lengths 1 5 --max-candidates 1000000
hashcrypt-rs crack <JOOMLA_TARGET> --algo joomla_md5 --wordlist small-words.txt
hashcrypt-rs crack <WPA_22000_TARGET> --algo wpa_pmkid --wordlist small-words.txt
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt
hashcrypt-rs hashlist --file encoded-targets.txt --wordlist small-words.txt
hashcrypt-rs hashlist --file salted-targets.txt --wordlist words.txt
hashcrypt-rs hashlist --file targets.txt --wordlist words.txt --rules capitalize,append-years
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --wordlist words.txt
hashcrypt-rs crack <HASH> --algo sha256_pass_salt --salt pepper --brute ab --lengths 1 2
hashcrypt-rs history
hashcrypt-rs stats
hashcrypt-rs clear-history
hashcrypt-rs export --format json --output audit.json
hashcrypt-rs export --format csv --algo md5 --status recovered --query deadbeef --from-date 2026-12-01 --to-date 2026-12-07 --output md5-recovered.csv
hashcrypt-rs history --decrypt-plaintext
hashcrypt-rs export --format json --output recovered.json --decrypt-plaintext
hashcrypt-rs serve --bind 127.0.0.1:5001
# Optional API authentication (PowerShell): $env:HASHCRYPT_API_TOKEN = '<random secret, 32+ bytes>'
```

The Rust backend stores audit entries in the same SQLite table layout as the Python application. It honors `HASHCRYPT_DATA_DIR` and uses `audit_log.db` within that directory. The explicit `--db` option is available for CLI audit commands.

Dictionary mutation rules are available for digest dictionary and hashlist searches through `--rules`. Supported rules are `capitalize`, `upper`, `lower`, `leetspeak`, `append-digits` (0–99), `append-years` (2000–2030), and `all`. Originals are tested first, candidates are deduplicated in stable order, and expansion is capped at 250,000 candidates. Mutation rules are not accepted with brute-force, salted, or adaptive searches. Adaptive hashlist and brute-force searches are limited to 128 candidates per target.

Brute-force candidate budgets default to 1,000,000 and have a hard maximum of 10,000,000. Charset input is limited to 32 unique characters and candidate lengths to 1–8.
The `export` command supports `--algo`, `--status`, `--query`, `--from-date`, and `--to-date` filters; date bounds are inclusive UTC calendar dates in `YYYY-MM-DD` format.

Recovered plaintext is never stored in cleartext by the Rust CLI. Add `--encrypt-plaintext` to `crack` or `hashlist` to store the shared Python-compatible `HCPT v1` AES-256-GCM envelope. Use `--decrypt-plaintext` with `history` or `export` to decrypt it. The passphrase is prompted without terminal echo; the optional `HASHCRYPT_ENCRYPTION_PASSPHRASE` environment variable is supported for automation. The envelope uses PBKDF2-HMAC-SHA256 with 600,000 iterations and authenticates the algorithm and target hash as associated data.


The Rust API currently exposes:

The Rust API remains loopback-only (default `127.0.0.1`) and now supports optional bearer-token authentication. Set `HASHCRYPT_API_TOKEN` to a secret of at least 32 bytes before starting `serve`; when configured, every API route requires `Authorization: Bearer <token>`. The API also rejects non-loopback `Host` values and cross-origin browser mutations. If the variable is absent, the API keeps its local-development behavior without a token. The bearer token is an additional local safeguard, not permission to expose the server remotely: non-loopback binds remain rejected until a separately reviewed remote-authentication and transport-security design exists. Job status responses can contain a recovered candidate, so protect the local machine and token.

- `GET /healthz`
- `GET /api/formats`
- `POST /api/v1/mutate` with JSON `{"words":["hash","hash"],"rules":["capitalize","leetspeak"]}`; returns a versioned, deduplicated candidate list. Rules are bounded to 50,000 candidates and 8 MiB of output; input is limited to 10,000 words, 256 bytes per word, and 1 MiB total word data.
- `POST /api/hash` with JSON `{"algorithm":"sha256","value":"password"}` (salted formats also accept an explicit `salt` field)
- `POST /api/crack/bcrypt` with JSON `{"target":"<encoded-bcrypt-hash>","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 128 entries.
- `POST /api/crack/sha512crypt` with JSON `{"target":"<encoded-SHA-512crypt-hash>","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 128 entries and rounds are capped at 1,000,000.
- `POST /api/crack/phpass` with JSON `{"target":"<encoded-PHPass-hash>","candidates":["candidate1","candidate2"]}`; supports portable `P` and phpBB `H` identifiers, caps candidate arrays at 128 entries, and rejects rounds above 13.
- `POST /api/crack/lm` with JSON `{"target":"<16-or-32-hex-LM-hash>","candidates":["candidate1","candidate2"]}`; supports full LM hashes or the first 16-character half, with at most 128 candidates. LM is obsolete and intended only for legacy verification.
- `POST /api/jobs` with JSON `{"algorithm":"sha256","target":"<hex-digest>","candidates":["candidate1","candidate2"]}` starts an asynchronous bounded search job. Salted formats also require `salt`; adaptive formats retain their 128-candidate ceiling. Other jobs accept at most 250,000 candidates, with 4 KiB per candidate and 64 MiB total candidate data; at most 1,000 active/retained jobs are held in memory.
- `GET /api/jobs/{id}` returns job progress and the recovered candidate when found; `POST /api/jobs/{id}/pause`, `/resume`, and `/cancel` control a running job.
- `GET /api/jobs/{id}/checkpoint` returns a versioned checkpoint with a SHA-256 fingerprint of the ordered candidate list, without embedding candidate plaintext. Resume after a process restart with `POST /api/jobs/resume`, passing that checkpoint and the exact same candidate list again.
- `POST /api/crack/salted` with JSON `{"algorithm":"sha256_pass_salt","target":"<hex-digest>","salt":"pepper","candidates":["candidate1","candidate2"]}`; candidate arrays are capped at 250,000 entries.
- `POST /api/identify` with JSON `{"value":"..."}`

The `/api/formats` catalog reports `supports_hashing`, `candidate_search`, `supports_hashlist`, and any per-format candidate limit; bcrypt, SHA-512crypt, PHPass, and LM are search-only and are not accepted by `/api/hash`.

The API intentionally refuses non-loopback bind addresses. Optional bearer authentication is enforced on every route whenever `HASHCRYPT_API_TOKEN` is configured; tokens shorter than 32 bytes are rejected at startup. Loopback `Host` validation and same-origin checks on browser mutations provide additional DNS-rebinding/CSRF defenses; command-line clients without an `Origin` header remain supported.

## Current Rust scope and limitations

The current native digest core includes MD4, MD5, NTLM, SHA-1, SHA-2, SHA-3, RIPEMD-160 and BLAKE2b/BLAKE2s, plus mixed-format dictionary hashlist parsing/search.

The Rust candidate verifier now also supports Joomla salted MD5, Django SHA-1, Django PBKDF2-SHA1/SHA256, Drupal 7, ASP.NET Identity V3, NetNTLMv2, and WPA PMKID (22000). These structured formats are search-only, support dictionary/hashlist/bounded brute-force paths, and are limited to 128 candidates per target. WPA EAPOL remains identify-only.

This is an incremental backend, not full Python/Rust parity yet. The eight explicit fast salted formats (`md5`, `sha1`, `sha256`, and `sha512`, with password+salt or salt+password ordering) now support single-target dictionary search, mixed hashlist search, and bounded brute-force search when the explicit salt is supplied. Hashlist entries use `algorithm:salt:digest`; CLI and audit logging keep the salt in the shared SQLite `salt_used` field rather than mixing it into the stored digest. Bcrypt is supported in the Rust library, CLI, and API with at most 128 candidates per target and cost factors 4–12. SHA-512crypt is supported with at most 128 candidates per target and a rounds ceiling of 1,000,000; its MCF target is validated before verification. Both now work in single-target dictionary, mixed hashlist, and bounded brute-force search. All four adaptive formats are listed in the API catalog, support mixed hashlist and bounded brute-force search with a 128-candidate ceiling, and remain excluded from hash-generation modes. PHPass supports portable WordPress `P` and phpBB `H` hashes with a rounds ceiling of 13. LM supports Passlib-compatible uppercase/CP437 handling, full or first-half hashes, and is restricted to 128 candidates because it is a legacy, cryptographically broken scheme. Job lifecycle endpoints provide asynchronous jobs, progress, pause/resume/cancel controls, and portable version-1 checkpoints. Job metadata and checkpoint snapshots are persisted in the shared SQLite database and exposed through `GET /api/jobs`; `GET /api/jobs/:id/checkpoint` can retrieve a saved checkpoint after a server restart. Candidate plaintext lists are never persisted: clients must retain and re-submit the exact same ordered candidate list to `POST /api/jobs/resume`. Progress snapshots are flushed every 16 candidates and on terminal/control transitions, so an abrupt process failure can require rechecking up to 15 candidates from the latest checkpoint. Jobs marked `interrupted` in history need to be resumed explicitly with that checkpoint and the original candidate list. Remote authenticated hosting and the Python dashboard UI are still not implemented. Brute-force supports the fast salted digest formats with an explicit salt, the four adaptive formats, and the encoded formats listed above with a 128-candidate ceiling. Remaining Python encoded formats (including MD5-crypt, SHA-256-crypt, PBKDF2 MCF variants, scrypt, Argon2, and NetNTLMv1) still require Rust parity work. Encrypted audit storage and filtered CSV/JSON history export are compatible with Python, but full feature parity is not complete. Continue using the Python backend for the unsupported features.

The Rust crate is deliberately isolated so adding it does not replace or alter the existing Python engine.


Job history is available at `GET /api/jobs` (latest 100 records; the SQLite table retains at most 1,000). Checkpoints are persisted without candidate plaintext and can be retrieved after restart using `GET /api/jobs/:id/checkpoint`. The history's `matched` flag records whether a match was found without retaining the recovered value; a completed matched checkpoint cannot be resumed without its in-memory match result.
