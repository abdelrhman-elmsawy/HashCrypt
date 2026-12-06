use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;

pub const ENCRYPTION_MAGIC: &[u8; 5] = b"HCPT\x01";
pub const KDF_ITERATIONS: u32 = 600_000;
pub const MIN_KDF_ITERATIONS: u32 = 100_000;
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;
const AAD_PREFIX: &[u8] = b"HashCrypt audit plaintext v1\x00";

pub fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < 12 {
        return Err(anyhow!("encryption passphrase must contain at least 12 characters"));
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
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut key);
    Ok(key)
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
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key(passphrase, &salt, KDF_ITERATIONS)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| anyhow!("could not initialize AES-256-GCM"))?;
    let aad = associated_data(algorithm, target_hash)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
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
        return Err(anyhow!("encrypted audit value is truncated or has an unknown format"));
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
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| anyhow!("could not initialize AES-256-GCM"))?;
    let aad = associated_data(algorithm, target_hash)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("could not decrypt audit plaintext: passphrase is incorrect or data is damaged"))?;
    String::from_utf8(plaintext)
        .map_err(|_| anyhow!("decrypted audit plaintext is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hcpt_envelope_round_trips_and_authenticates_metadata() {
        let plaintext = "native encrypted result — password";
        let passphrase = "hashcrypt-ci-pass";
        let algorithm = "sha256";
        let target = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
        let envelope = encrypt_plaintext(plaintext, passphrase, algorithm, target).unwrap();
        assert!(envelope.starts_with(ENCRYPTION_MAGIC));
        assert_eq!(
            u32::from_be_bytes(envelope[21..25].try_into().unwrap()),
            KDF_ITERATIONS
        );
        assert_eq!(
            decrypt_plaintext(&envelope, passphrase, algorithm, target).unwrap(),
            plaintext
        );
        assert!(decrypt_plaintext(&envelope, "wrong-password-123", algorithm, target).is_err());
        assert!(decrypt_plaintext(&envelope, passphrase, "md5", target).is_err());
    }

    #[test]
    fn hcpt_rejects_short_passphrases_and_invalid_envelopes() {
        assert!(encrypt_plaintext("x", "short", "md5", "00").is_err());
        assert!(decrypt_plaintext(b"not-hcpt", "long-enough-pass", "md5", "00").is_err());
    }
}
