//! Compatibility-only digest implementations used to verify legacy hash formats.
//!
//! Algorithms such as MD4, MD5, SHA-1, RIPEMD-160, and LM/DES are intentionally
//! weak and are retained solely so HashCrypt can recognize and compare existing
//! legacy digests during authorized offline audits. They are not acceptable for
//! password storage, authentication, signatures, integrity protection, encryption,
//! or any newly generated security token. New security-sensitive operations must
//! use the dedicated modern primitives in `crypto` (AES-256-GCM and PBKDF2-HMAC-SHA256).
//!
//! Keep this module isolated from credential storage, authentication, integrity
//! decisions, encryption, and network/file handling. Do not add callers that use
//! these functions to protect newly created credentials or application data.

use anyhow::{anyhow, Result};
use blake2::{Blake2b512, Blake2s256};
use digest::Digest;
use hmac::{Hmac, Mac};
use md4::Md4;
use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};

use crate::normalize_algorithm;

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;

/// HMAC-MD5 used only to verify legacy NetNTLMv2 challenge-response captures.
pub fn hmac_md5(key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <HmacMd5 as Mac>::new_from_slice(key).map_err(|_| anyhow!("invalid HMAC-MD5 key"))?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// HMAC-SHA1 used only to verify legacy WPA PMKID capture records.
pub fn hmac_sha1(key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    let mut mac =
        <HmacSha1 as Mac>::new_from_slice(key).map_err(|_| anyhow!("invalid HMAC-SHA1 key"))?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn digest_hex(algorithm: &str, value: &[u8]) -> Result<String> {
    let algorithm = normalize_algorithm(algorithm)?;
    let digest = match algorithm {
        "md4" => Md4::digest(value).to_vec(),
        "md5" => Md5::digest(value).to_vec(),
        "ntlm" => {
            let utf16le: Vec<u8> = String::from_utf8_lossy(value)
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            Md4::digest(utf16le).to_vec()
        }
        "sha1" => Sha1::digest(value).to_vec(),
        "sha224" => Sha224::digest(value).to_vec(),
        "sha256" => Sha256::digest(value).to_vec(),
        "sha384" => Sha384::digest(value).to_vec(),
        "sha512" => Sha512::digest(value).to_vec(),
        "sha512_224" => Sha512_224::digest(value).to_vec(),
        "sha512_256" => Sha512_256::digest(value).to_vec(),
        "sha3_224" => Sha3_224::digest(value).to_vec(),
        "sha3_256" => Sha3_256::digest(value).to_vec(),
        "sha3_384" => Sha3_384::digest(value).to_vec(),
        "sha3_512" => Sha3_512::digest(value).to_vec(),
        "ripemd160" => Ripemd160::digest(value).to_vec(),
        "blake2b" => Blake2b512::digest(value).to_vec(),
        "blake2s" => Blake2s256::digest(value).to_vec(),
        _ => return Err(anyhow!("unsupported Rust hash format: {algorithm}")),
    };
    Ok(hex::encode(digest))
}

use des::{
    cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit},
    Des,
};

fn lm_des_key(key: &[u8; 7]) -> [u8; 8] {
    [
        key[0] & 0xfe,
        ((key[0] << 7) | (key[1] >> 1)) & 0xfe,
        ((key[1] << 6) | (key[2] >> 2)) & 0xfe,
        ((key[2] << 5) | (key[3] >> 3)) & 0xfe,
        ((key[3] << 4) | (key[4] >> 4)) & 0xfe,
        ((key[4] << 3) | (key[5] >> 5)) & 0xfe,
        ((key[5] << 2) | (key[6] >> 6)) & 0xfe,
        (key[6] << 1) & 0xfe,
    ]
}

/// Compute a NetNTLMv1 24-byte challenge response from a 16-byte NT hash.
/// This compatibility-only DES operation is for authorized offline verification.
pub(crate) fn netntlmv1_response(nt_hash: &[u8], challenge_data: &[u8]) -> Result<Vec<u8>> {
    if nt_hash.len() != 16 || !matches!(challenge_data.len(), 8 | 16) {
        return Err(anyhow!(
            "NetNTLMv1 requires a 16-byte NT hash and an 8- or 16-byte challenge"
        ));
    }
    let mut challenge = [0u8; 8];
    if challenge_data.len() == 8 {
        challenge.copy_from_slice(challenge_data);
    } else {
        let digest = Md5::digest(challenge_data);
        challenge.copy_from_slice(&digest[..8]);
    }

    let mut padded = [0u8; 21];
    padded[..16].copy_from_slice(nt_hash);
    let mut response = Vec::with_capacity(24);
    for chunk in padded.chunks_exact(7) {
        let key_bytes: [u8; 7] = chunk.try_into().expect("seven-byte NetNTLMv1 key chunk");
        let key = lm_des_key(&key_bytes);
        // DES is mandated by the legacy NetNTLMv1 wire format. This path only verifies
        // existing challenge/response captures; it must never encrypt new application data.
        // codeql[rust/weak-cryptographic-algorithm]
        let cipher = Des::new_from_slice(&key)
            .map_err(|error| anyhow!("invalid NetNTLMv1 DES key: {error}"))?;
        let mut block = GenericArray::clone_from_slice(&challenge);
        cipher.encrypt_block(&mut block);
        response.extend_from_slice(&block);
    }
    Ok(response)
}

/// Compute the legacy LM hash using Passlib-compatible uppercase then CP437 encoding.
pub fn compute_lm_hash(password: &str) -> Result<String> {
    let uppercase = password.to_uppercase();
    let encoded =
        oem_cp::encode_string_checked(&uppercase, &oem_cp::code_table::ENCODING_TABLE_CP437)
            .ok_or_else(|| anyhow!("LM password contains characters not representable in CP437"))?;

    let mut padded = [0u8; 14];
    let length = encoded.len().min(14);
    padded[..length].copy_from_slice(&encoded[..length]);

    let magic = *b"KGS!@#$%";
    let mut digest = [0u8; 16];
    for (index, chunk) in padded.chunks_exact(7).enumerate() {
        let key_bytes: [u8; 7] = chunk.try_into().expect("seven-byte LM key chunk");
        let key = lm_des_key(&key_bytes);
        // LM is a legacy password-hash format; DES is required only to reproduce its
        // historical digest for offline compatibility verification.
        // codeql[rust/weak-cryptographic-algorithm]
        let cipher =
            Des::new_from_slice(&key).map_err(|error| anyhow!("invalid LM DES key: {error}"))?;
        let mut block = GenericArray::clone_from_slice(&magic);
        cipher.encrypt_block(&mut block);
        digest[index * 8..(index + 1) * 8].copy_from_slice(&block);
    }
    Ok(hex::encode(digest))
}
