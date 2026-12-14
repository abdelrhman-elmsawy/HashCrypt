# Legacy digest security boundary

HashCrypt supports old digest formats because authorized offline audits sometimes
need to identify and compare existing hashes. This compatibility requirement does
not make those algorithms safe.

## Legacy-only algorithms

MD4, MD5, SHA-1, RIPEMD-160, and LM are retained only for legacy-format
identification and candidate comparison. NetNTLMv1 is retained only for legacy
challenge-response comparison and requires DES because the historical wire
format mandates it. LM also requires DES to reproduce its historical digest.
These primitives must not be used for:

- password storage or authentication;
- digital signatures or integrity protection;
- encryption, key derivation, or newly generated security tokens;
- any new security-sensitive application feature.

The Rust implementation is isolated in
`rust/src/legacy_hash_compat.rs`. Python's MD4 provider call is isolated in
`hashcrypt/cracker.py::_md4`; the OpenSSL provider is explicitly told that the
operation is not for security use with `usedforsecurity=False`. If the provider
does not offer MD4, the existing compatibility fallback remains available.

## Modern security-sensitive operations

Use the dedicated `rust/src/crypto.rs` implementation for encrypted audit
plaintext. It uses AES-256-GCM with authenticated metadata and PBKDF2-HMAC-SHA256
with a bounded work factor. Do not route new credential or application-security
features through the legacy digest API.

## Enforcement

The CI check `packaging/check_legacy_crypto_boundary.py` verifies that the
legacy Rust primitives stay inside the compatibility module and that Python's
MD4 provider use remains confined to the compatibility helper with
`usedforsecurity=False` and its narrowly scoped CodeQL suppression comment.
