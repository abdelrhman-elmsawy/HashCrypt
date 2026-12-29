# Security Policy

HashCrypt takes security seriously. This policy describes supported release lines, private vulnerability reporting, the project's security boundaries, and precautions for handling audit data.

HashCrypt is an offline password-auditing tool for coursework, controlled laboratories, and security assessments that you own or are explicitly authorized to perform. It is not an authentication service, a multi-user security platform, or a substitute for a professionally reviewed security assessment.

## Supported Versions

Security fixes are provided for the latest stable release line only. Users should update to the latest patch release in that line before reporting an issue.

| Version | Security Support |
|---|---|
| 2.6.x (latest stable release line; current release: 2.6.1) | Supported |
| 2.5.x and earlier | Not supported |

Older releases may contain known issues that have since been corrected. Reports against unsupported versions may be assessed against the latest supported release, but fixes are not promised for older lines.

## Reporting a Vulnerability

**Do not disclose suspected security vulnerabilities through public GitHub Issues, Discussions, Pull Requests, or public posts.**

Please use the repository's private vulnerability reporting feature from the **Security** tab when it is available. If private reporting is unavailable, contact the maintainer through the GitHub profile below and request a private reporting channel before sending technical details.

- **Repository:** https://github.com/abdelrhman-elmsawy/HashCrypt
- **Maintainer:** Abdelrhman Elmsawy
- **Maintainer profile:** https://github.com/abdelrhman-elmsawy

### What to Include

A useful report should include:

- A clear description of the suspected vulnerability and its potential impact.
- The affected HashCrypt version, backend (Python or Rust), and relevant component or endpoint.
- Operating system and, where relevant, Python or Rust toolchain version.
- Minimal steps to reproduce the issue, including expected and actual behavior.
- Relevant sanitized logs, crash traces, or proof-of-concept material.
- Any known prerequisites, configuration, or deployment assumptions.

Please remove real passwords, recovered plaintext, private hashes, personal data, API tokens, encryption passphrases, and confidential audit records before sharing diagnostic material. Do not attach production wordlists or databases.

### Response and Disclosure Process

Reports will be reviewed as promptly as reasonably possible. The process may include initial triage, reproduction, impact analysis, identification of affected versions, development and testing of a corrective change, and publication of security guidance or a fixed release.

There is no guaranteed response or remediation deadline. Timing depends on severity, reproducibility, affected components, and the complexity of a safe fix. Please allow the maintainer a reasonable opportunity to investigate and address a confirmed issue before public disclosure. Coordinated disclosure is preferred.

## Security Scope

Examples of issues that may qualify for security review include:

- Unauthorized access to local application data, audit records, or recovered results.
- Sensitive information exposure through APIs, logs, errors, exports, checkpoints, or uploaded files.
- SQL injection, unsafe database operations, command execution, or path traversal.
- Authentication, authorization, Host validation, origin validation, or access-control weaknesses.
- Unsafe web dashboard behavior or unintended network exposure.
- Dependency vulnerabilities with a demonstrable impact on HashCrypt.
- Resource-exhaustion conditions caused by a demonstrable input-validation or resource-governance flaw.
- Build, release, or artifact-integrity weaknesses affecting distributed HashCrypt binaries.

The following are not security vulnerabilities by themselves, unless a separate security impact is demonstrated:

- Hash identification returning an incorrect, incomplete, or ambiguous candidate.
- Expected limitations of supported hash formats or cryptographic algorithms.
- Performance differences between execution modes.
- Issues requiring physical access to a user's machine without an additional security impact.
- Vulnerabilities in unrelated third-party software with no demonstrated impact on HashCrypt.

## Legacy Hash Algorithm Boundary

HashCrypt retains legacy digest and challenge-response compatibility (including MD4, MD5, SHA-1, RIPEMD-160, LM, NTLM, and NetNTLM formats) so an operator can identify and verify existing records during explicitly authorized offline audits.

These legacy primitives are **not secure choices for new systems** and must not be used for new password storage, authentication, digital signatures, integrity protection, encryption, key derivation, or newly generated security tokens. In particular, DES is retained only where required to reproduce historical LM or NetNTLMv1 values; its presence is a compatibility exception, not an endorsement of DES.

The legacy digest implementation is a narrow verifier boundary: it computes the historical value for a supplied candidate so it can be compared with an operator-provided target. It must not gain new credential-storage or application-security responsibilities. Code-scanning findings involving these exact compatibility paths must be reviewed against the documented boundary; this exception must never be used to dismiss unrelated or newly introduced weak-cryptography findings.

See [Legacy digest security boundary](docs/legacy-hash-security.md) and [CodeQL legacy-cryptography dispositions](docs/SECURITY-CODEQL-DISPOSITIONS.md) for implementation scope and the documented handling of compatibility-only findings.

## Important Security Considerations

### Web Dashboard and Network Exposure

- The standard `hashcrypt web` command is unauthenticated and defaults to `127.0.0.1`. Its launcher rejects non-loopback bind addresses. Keep this local-only mode on loopback; do not expose it directly to a LAN or the internet.
- The Python Flask application contains a separate protected web mode. It requires `HASHCRYPT_PUBLIC_ACCESS=1`, a configured `HASHCRYPT_WEB_USERNAME`, a `HASHCRYPT_WEB_PASSWORD` of at least 24 characters, and an exact hostname allowlist through `HASHCRYPT_WEB_ALLOWED_HOSTS` (the platform-provided `RENDER_EXTERNAL_HOSTNAME` is also recognized). Protected requests require HTTPS, HTTP Basic Authentication, an allowed Host, and same-origin checks for state-changing requests.
- Those code-level checks do not provide multi-user accounts, roles, tenant isolation, or per-user audit ownership. Use a unique randomly generated password, restrict access to one trusted operator, and do not treat this mode as a complete deployment or reverse-proxy security review. The repository does not currently provide a general-purpose deployment guide; do not assume an arbitrary hosting or proxy configuration is safe.
- The experimental Rust API is loopback-only (default `127.0.0.1:5001`) and rejects non-loopback bind addresses. `HASHCRYPT_API_TOKEN` is an optional local safeguard, not permission to expose the Rust API remotely. The Rust service has no built-in TLS or approved remote-proxy trust model. Do not expose it through a public interface, reverse proxy, tunnel, or network port mapping.
- Capability flags describe only the API endpoint that returns them; they are not an application-wide feature inventory or an authorization decision. In particular, Python's versioned Jobs API is read-only while Python Live Session controls are exposed through separate routes. Server-side validation and the applicable access controls remain authoritative.
- Do not weaken loopback restrictions, Host checks, origin checks, authentication, or request limits to make a deployment work.

See [Rust remote-hosting security review](docs/RUST-REMOTE-HOSTING-SECURITY.md) and [remote-hosting threat model](docs/REMOTE-HOSTING-THREAT-MODEL.md). The Rust remote-hosting decision documented there is **NOT READY**.

### Audit Database, Encryption, and Checkpoints

- Audit records can contain target hashes, notes, wordlist paths, and execution metadata. Treat the SQLite database and exported CSV/JSON reports as sensitive.
- Recovered plaintext is not retained by default. Encrypted audit-plaintext retention is optional and requires explicit configuration/unlock. The Python implementation uses AES-256-GCM with a fresh 128-bit salt and 96-bit nonce, deriving a 256-bit key with PBKDF2-HMAC-SHA-256 (600,000 iterations in newly written envelopes). The accepted stored-envelope work factor is bounded.
- The explicit `--store-plaintext` option stores recovered plaintext without encryption. Avoid it unless the assessment environment and data-handling requirements specifically allow plaintext retention.
- Checkpoints are for recovery of job progress and must not be treated as audit backups. The supported checkpoint design excludes recovered candidate plaintext. Keep checkpoint and audit files within the local per-user data directory and protect them with operating-system account permissions and appropriate backup controls.
- On POSIX systems, the SQLite audit database is created with restrictive owner-only file permissions. Do not assume this replaces host-level access controls, encrypted disks, or secure backup handling on every platform.

### Wordlists, Uploads, and Credentials

- Wordlists, hash lists, target hashes, and recovered values may be sensitive even when they are used only for offline audits.
- Never commit private wordlists, credentials, recovered passwords, audit databases, unlock passphrases, or API credentials to the repository.
- Keep test fixtures synthetic and separate from production or personal credential material.
- Review diagnostic files and exports before sharing them. Remove secrets and personal data.

### Authorized Use

Only test hashes, systems, and data that you own or have explicit permission to assess. HashCrypt must not be used to gain unauthorized access to accounts, systems, or information. The operator is responsible for complying with applicable laws, contracts, and organizational rules.

## Security Updates

Security-related fixes and material announcements are documented in the official [release notes](RELEASE-NOTES.md) and [changelog](CHANGELOG.md). The latest stable release and its verified distribution assets (including `SHA256SUMS.txt`, `BUILD-PROVENANCE.txt`, and GitHub build-provenance attestations) are available from [GitHub Releases](https://github.com/abdelrhman-elmsawy/HashCrypt/releases).

---

**Maintained by:** Abdelrhman Elmsawy  
**Project:** HashCrypt  
**Current stable release:** 2.6.1  
**License:** MIT
