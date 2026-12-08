# Security Policy

HashCrypt takes security seriously. This document explains which versions receive security updates, how to report vulnerabilities, and the security practices expected when using the project.

## Supported Versions

Security fixes are provided for the latest supported release line.

| Version | Security Support |
|---|---|
| 2.2.x | Supported |
| Versions below 2.2 | Not supported |

Users are strongly encouraged to upgrade to the latest available version before reporting a security issue.

HashCrypt 2.2.0 is currently classified as a Beta release. It has not been certified as production software.

## Reporting a Vulnerability

**Please do not disclose security vulnerabilities through public GitHub Issues, Discussions, or Pull Requests.**

To report a vulnerability:

1. Use GitHub's private vulnerability reporting feature through the repository's **Security** tab, if available.
2. If private reporting is unavailable, contact the repository maintainer through their GitHub profile and request a private reporting channel before sharing technical details.
3. Include enough information to help reproduce and assess the issue safely.

**Repository:**  
https://github.com/abdelrhman-elmsawy/HashCrypt

**Maintainer:**  
Abdelrhman Elmsawy  
https://github.com/abdelrhman-elmsawy

### What to Include

When submitting a report, please provide:

- A clear description of the suspected vulnerability.
- The affected HashCrypt version and relevant component.
- Operating system and Python version.
- Steps required to reproduce the issue.
- Expected behavior and actual behavior.
- Potential security impact.
- Relevant logs or proof-of-concept material, with sensitive information removed.

Please avoid including real passwords, private hashes, personal data, or confidential audit records in reports.

## Response and Disclosure Process

Reports will be reviewed as promptly as reasonably possible.

The review process may include:

1. Initial assessment and verification.
2. Determination of affected versions and security impact.
3. Development and testing of a corrective change, where applicable.
4. Publication of relevant security guidance or a fixed release.

Response and remediation timelines depend on the severity and complexity of the issue.

Please allow the maintainer a reasonable opportunity to investigate and address a confirmed vulnerability before publicly disclosing it.

## Security Scope

Security reports may concern:

- Unauthorized access to local data or application functionality.
- Unsafe handling or unintended exposure of sensitive information.
- SQL injection or other database security vulnerabilities.
- Command execution or path-handling vulnerabilities.
- Insecure web dashboard behavior.
- Dependency vulnerabilities that materially affect HashCrypt.
- Authentication, authorization, or access-control weaknesses, where applicable.
- Denial-of-service conditions caused by a demonstrable security flaw.

The following are not automatically considered security vulnerabilities:

- Hash identification producing an incorrect or ambiguous candidate.
- Expected limitations of supported hashing algorithms.
- Performance differences between execution modes.
- Issues requiring physical access to a user's machine without demonstrating an additional security impact.
- Vulnerabilities in unrelated third-party software without a demonstrated impact on HashCrypt.

## Legacy Hash Algorithm Boundary

HashCrypt deliberately computes legacy digests (including MD4, MD5, SHA-1, LM, and NTLM) only to identify and verify existing hash formats during explicitly authorized offline audits. These algorithms are not approved for protecting new passwords, authenticating users, signing data, encrypting data, or storing secrets.

The digest engine is a compatibility/verifier boundary: it accepts a candidate and computes the exact legacy digest required to compare it with a supplied target. It does not create password-storage records. New audit plaintext encryption uses AES-256-GCM with a random 128-bit salt, a random 96-bit nonce, and PBKDF2-HMAC-SHA-256 with 600,000 iterations. The KDF work factor is bounded when reading stored envelopes.

Static analyzers may report legacy digest calls as weak password hashing because candidate strings are password-like inputs. In this application those calls are the core verification operation, not a password-storage mechanism. Such findings must be reviewed against this boundary and must never be dismissed if a weak digest is introduced into authentication, credential storage, integrity protection, or any other security-sensitive feature.

The same distinction applies to LM/DES compatibility: it exists solely to audit old LM hashes and must never be used to protect new data.

## Important Security Considerations

HashCrypt is an educational password-auditing tool intended for coursework, controlled laboratories, and explicitly authorized security assessments.

Users should observe the following precautions:

### Web Dashboard

- The default `hashcrypt web` launcher is unauthenticated and must remain bound to the loopback address (`127.0.0.1`).
- Remote hosting is supported only through the protected deployment mode described in [DEPLOYMENT.md](DEPLOYMENT.md).
- Protected mode requires HTTP Basic Authentication with a unique password of at least 24 characters, an exact hostname allowlist, HTTPS, and same-origin checks for state-changing requests.
- Keep remote access limited to one trusted operator. The dashboard does not provide multi-user accounts or tenant isolation.
- Do not expose an unauthenticated dashboard or share the remote credentials with untrusted users.

### Audit Database

- Audit records may contain target hashes, notes, wordlist paths, and execution metadata.
- Recovered plaintext is not stored by default.
- The `--store-plaintext` option explicitly enables plaintext storage and should only be used in controlled environments.
- Protect audit databases and exported CSV files as sensitive information.

### Wordlists and Credentials

- Never commit private wordlists, credentials, recovered passwords, or sensitive audit databases to the repository.
- Store test data separately from production or personal credentials.
- Review files before sharing diagnostic information.

### Authorized Use

Only test hashes, systems, and data that you own or have explicit permission to assess.

HashCrypt must not be used to gain unauthorized access to accounts, systems, or information.

## Security Updates

Security-related fixes and relevant announcements will be documented through the repository's official release notes and changelog.

Users should follow the repository for updates:

https://github.com/abdelrhman-elmsawy/HashCrypt

---

**Maintained by Abdelrhman Elmsawy**  
**Project:** HashCrypt  
**License:** MIT
