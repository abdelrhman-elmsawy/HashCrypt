use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use anyhow::{anyhow, Result};
use pbkdf2::pbkdf2_hmac_array;
use rand::{rngs::SysRng, TryRng};
use sha2::Sha256;

pub const ENCRYPTION_MAGIC: &[u8; 5] = b"HCPT\x01";
pub const KDF_ITERATIONS: u32 = 600_000;
pub const MIN_KDF_ITERATIONS: u32 = 100_000;
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;
const AAD_PREFIX: &[u8] = b"HashCrypt audit plaintext v1\x00";

pub fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < 12 {
        return Err(anyhow!(
            "encryption passphrase must contain at least 12 characters"
        ));
    }
    Ok(())
}

fn associated_data(algorithm: &str, target_hash: &str) -> Result<Vec<u8>> {
    if !target_hash.is_ascii() {
        return Err(anyhow!("audit target hash must be ASCII"));
    }
    let mut aad = Vec::with_capacity(AAD_PREFIX.len() + algorithm.len() + target_hash.len() + 1);
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(algorithm.as_bytes());
    aad.push(0);
    aad.extend_from_slice(target_hash.as_bytes());
    Ok(aad)
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    validate_passphrase(passphrase)?;
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(anyhow!("encrypted audit KDF work factor is invalid"));
    }
    Ok(pbkdf2_hmac_array::<Sha256, 32>(
        passphrase.as_bytes(),
        salt,
        iterations,
    ))
}

fn os_random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = Vec::with_capacity(N);
    while out.len() < N {
        let word = SysRng
            .try_next_u64()
            .map_err(|_| anyhow!("could not read OS randomness"))?;
        let remaining = N - out.len();
        out.extend_from_slice(&word.to_le_bytes()[..remaining.min(8)]);
    }
    out.try_into()
        .map_err(|_| anyhow!("could not build random byte array"))
}

/// Encrypt with the byte-for-byte envelope format used by Python storage.py:
/// HCPT\\x01 || 16-byte salt || 4-byte big-endian rounds || 12-byte nonce || AES-GCM.
pub fn encrypt_plaintext(
    plaintext: &str,
    passphrase: &str,
    algorithm: &str,
    target_hash: &str,
) -> Result<Vec<u8>> {
    validate_passphrase(passphrase)?;
    let salt: [u8; 16] = os_random_bytes()?;
    let nonce: [u8; 12] = os_random_bytes()?;

    let key = derive_key(passphrase, &salt, KDF_ITERATIONS)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("could not initialize AES-256-GCM"))?;
    let aad = associated_data(algorithm, target_hash)?;
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("could not encrypt audit plaintext"))?;

    let mut envelope = Vec::with_capacity(
        ENCRYPTION_MAGIC.len() + salt.len() + 4 + nonce.len() + ciphertext.len(),
    );
    envelope.extend_from_slice(ENCRYPTION_MAGIC);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&KDF_ITERATIONS.to_be_bytes());
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypt an HCPT v1 envelope produced by either the Python or Rust backend.
pub fn decrypt_plaintext(
    envelope: &[u8],
    passphrase: &str,
    algorithm: &str,
    target_hash: &str,
) -> Result<String> {
    validate_passphrase(passphrase)?;
    let minimum = ENCRYPTION_MAGIC.len() + 16 + 4 + 12 + 16;
    if envelope.len() < minimum || !envelope.starts_with(ENCRYPTION_MAGIC) {
        return Err(anyhow!(
            "encrypted audit value is truncated or has an unknown format"
        ));
    }

    let offset = ENCRYPTION_MAGIC.len();
    let salt = &envelope[offset..offset + 16];
    let rounds_bytes: [u8; 4] = envelope[offset + 16..offset + 20]
        .try_into()
        .map_err(|_| anyhow!("encrypted audit KDF metadata is invalid"))?;
    let rounds = u32::from_be_bytes(rounds_bytes);
    let nonce = &envelope[offset + 20..offset + 32];
    let ciphertext = &envelope[offset + 32..];

    let key = derive_key(passphrase, salt, rounds)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("could not initialize AES-256-GCM"))?;
    let aad = associated_data(algorithm, target_hash)?;
    let plaintext = cipher
        .decrypt(
            nonce
                .try_into()
                .map_err(|_| anyhow!("encrypted audit nonce is invalid"))?,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            anyhow!("could not decrypt audit plaintext: passphrase is incorrect or data is damaged")
        })?;
    String::from_utf8(plaintext)
        .map_err(|_| anyhow!("decrypted audit plaintext is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct CryptoVectors {
        plaintext: String,
        passphrase: String,
        algorithm: String,
        target: String,
        wrong_passphrase: String,
        wrong_algorithm: String,
        short_passphrase: String,
        invalid_envelope: String,
        invalid_target: String,
    }

    fn vectors() -> CryptoVectors {
        serde_json::from_str(include_str!("../tests/fixtures/crypto-vectors.json"))
            .expect("crypto test vectors must be valid JSON")
    }

    #[test]
    fn hcpt_envelope_round_trips_and_authenticates_metadata() {
        let vectors = vectors();
        let envelope = encrypt_plaintext(
            &vectors.plaintext,
            &vectors.passphrase,
            &vectors.algorithm,
            &vectors.target,
        )
        .unwrap();
        assert!(envelope.starts_with(ENCRYPTION_MAGIC));
        assert_eq!(
            u32::from_be_bytes(envelope[21..25].try_into().unwrap()),
            KDF_ITERATIONS
        );
        assert_eq!(
            decrypt_plaintext(
                &envelope,
                &vectors.passphrase,
                &vectors.algorithm,
                &vectors.target
            )
            .unwrap(),
            vectors.plaintext
        );
        assert!(decrypt_plaintext(
            &envelope,
            &vectors.wrong_passphrase,
            &vectors.algorithm,
            &vectors.target
        )
        .is_err());
        assert!(decrypt_plaintext(
            &envelope,
            &vectors.passphrase,
            &vectors.wrong_algorithm,
            &vectors.target
        )
        .is_err());
    }

    #[test]
    fn hcpt_rejects_short_passphrases_and_invalid_envelopes() {
        let vectors = vectors();
        assert!(encrypt_plaintext(
            &vectors.plaintext,
            &vectors.short_passphrase,
            &vectors.algorithm,
            &vectors.invalid_target
        )
        .is_err());
        let invalid = hex::decode(vectors.invalid_envelope).unwrap();
        assert!(decrypt_plaintext(
            &invalid,
            &vectors.passphrase,
            &vectors.algorithm,
            &vectors.invalid_target
        )
        .is_err());
    }
}
