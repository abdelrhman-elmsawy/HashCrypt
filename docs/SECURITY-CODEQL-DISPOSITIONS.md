# CodeQL legacy-cryptography dispositions

This document records the deliberately narrow compatibility-only uses that CodeQL
reports as weak hashing or weak cryptography. It is not a blanket acceptance of
weak cryptography.

## Rust findings

- Query `rust/weak-sensitive-data-hashing`: digest implementations are isolated
  in `rust/src/legacy_hash_compat.rs`. HashCrypt computes exact historical
  digests solely to compare an operator-supplied target during authorized offline
  audits. It does not create password-storage records or use these digests for
  authentication, signatures, integrity, encryption, or new secrets.
- Query `rust/weak-cryptographic-algorithm`: DES is used only by the LM
  compatibility verifier in the same isolated module.
- Rust CodeQL currently has no supported inline alert-suppression query. Do not
  add `// codeql[...]` comments expecting them to suppress Rust alerts; the
  upstream CodeQL project tracks the missing Rust suppression support:
  https://github.com/github/codeql/issues/21637

The module must remain a small, pure compatibility boundary. It must not gain
file, network, database, authentication, or application-storage responsibilities.
The CI boundary check rejects known legacy digest and DES APIs outside this file.

## Python finding

- Query `py/weak-sensitive-data-hashing`: the single MD4 provider call in
  `hashcrypt/cracker.py::_md4` is used only for MD4/NTLM compatibility
  verification. Its fallback implementation preserves operation on OpenSSL
  builds that do not expose MD4. The inline suppression is limited to that call.

## Security rule

These algorithms are not approved for protecting new passwords, authenticating
users, signing data, encrypting data, or storing secrets. New password storage
must use a dedicated adaptive password-hashing scheme (for example Argon2id,
scrypt, or appropriately configured PBKDF2); new audit plaintext encryption
continues to use AES-256-GCM with the documented PBKDF2-HMAC-SHA-256 key
derivation.

Do not dismiss unrelated findings or future uses of weak algorithms under this
disposition. Re-review this file and the CI boundary check whenever the
compatibility implementation changes.
