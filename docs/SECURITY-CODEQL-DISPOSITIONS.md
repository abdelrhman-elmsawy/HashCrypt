# CodeQL legacy-cryptography dispositions

This document records the deliberately narrow compatibility-only uses that CodeQL
reports as weak hashing or weak cryptography. It is not a blanket acceptance of
weak cryptography.

## Rust findings

- Query `rust/weak-sensitive-data-hashing`: digest implementations are isolated
  in `rust/src/legacy_hash_compat.rs`. HashCrypt computes exact historical
  digests solely to compare an operator-supplied target during authorized offline
  audits. It does not create password-storage records or use these digests for
  authentication, signatures, integrity, encryption, or new security tokens.
- Query `rust/weak-cryptographic-algorithm`: DES is mandated by the historical
  LM hash and NetNTLMv1 challenge-response formats. The two DES operations exist
  only to reproduce those exact legacy values for authorized offline comparison
  in `compute_lm_hash()` and `netntlmv1_response()`.
- The Rust CodeQL query currently has no supported inline alert-suppression
  mechanism. Do not add `// codeql[...]` comments expecting them to suppress
  Rust alerts; the upstream CodeQL project tracks the missing support:
  https://github.com/github/codeql/issues/21637
- The DES finding is therefore an intentional compatibility exception, not a
  claim that DES is secure. It remains visible while LM/NetNTLMv1 support is
  retained. Removing that finding without hiding analysis requires removing
  both DES-dependent legacy formats and their tests. Do not replace the
  implementation with hand-written DES, move it to evade scanning, or exclude
  the compatibility module from CodeQL.

The module must remain a small, pure compatibility boundary. It must not gain
file, network, database, authentication, integrity, or application-storage
responsibilities. The CI boundary check rejects known legacy digest and DES APIs
outside this file and asserts the expected number of DES call sites.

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

## Alert-specific administrative disposition

- CodeQL alert #152 on `main`, at the LM DES call in
  `rust/src/legacy_hash_compat.rs`, is an accepted legacy-compatibility
  exception. The repository owner approved an administrative **Won't fix**
  dismissal so the LM and NetNTLMv1 verification formats can remain available.
- This is a documented risk acceptance, not a claim that DES is secure. It
  does not suppress CodeQL, remove the finding from future scans, or authorize
  any additional DES use. Any new use of weak cryptography must be reviewed
  separately.
