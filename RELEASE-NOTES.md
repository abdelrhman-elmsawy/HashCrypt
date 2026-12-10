# HashCrypt 2.5.3

HashCrypt 2.5.3 is an official stable patch release for Windows x64 and Linux x86_64.

## Downloads

- Windows x64: hashcrypt-2.5.3-windows-x64.zip
- Linux x86_64: hashcrypt-2.5.3-linux-x86_64.tar.gz
- SHA-256: SHA256SUMS.txt
- Build provenance: BUILD-PROVENANCE.txt

## Security and reliability changes

- Added explicit CodeQL suppression annotations at the exact legacy algorithm call sites, with comments documenting why those operations are required by the original formats.
- Preserved DES/ECB exclusively for offline verification of existing NetNTLMv1 challenge-response records; no new encryption or credential-storage use is introduced.
- Preserved the Drupal 7 iterative SHA-512 and Joomla salted-MD5 procedures solely for verification of existing legacy records.
- Retained all security hardening from 2.5.2: bounded Rust checkpoint validation, typed checkpoint parsing, safer benchmark allocation, and Astro static asset path protections.

## Compatibility and security notes

- CodeQL suppressions document accepted legacy-format compatibility behavior; they do not make DES, MD5, or SHA-512 suitable for new password storage or encryption.
- Python remains the default, feature-complete application; Rust remains experimental and loopback-only.
- Legacy Joomla, Drupal 7, NetNTLMv1, and NetNTLMv2 verification retains protocol-mandated historical algorithms. These paths are for verifying existing records only; they must not be used to create new credentials or encrypt new application data.
- Python dashboard checkpoints and Rust job checkpoints are distinct schemas. Resume is same-backend only; no cross-backend conversion is claimed.
- Recovered plaintext is not retained by default. Encrypted retention and plaintext reveal require explicit opt-in and a valid unlock session.
- These are portable console applications, not native desktop installers. The Windows executable is not code-signed; the Linux target is x86_64 with compatible glibc.

## Verification

- CI passed across Python 3.9–3.13, Windows compatibility, Rust on Windows and Ubuntu, Astro desktop/mobile browser tests, and distribution builds.
- Portable Windows x64 and Linux x86_64 builds and clean-runner smoke verification passed for the release source commit.
- CodeQL analysis completed for Python, JavaScript/TypeScript, Rust, and GitHub Actions.

Use HashCrypt only for coursework, controlled labs, and security assessments you own or are explicitly authorized to perform.
