use anyhow::{anyhow, Result};
use blake2::{Blake2b512, Blake2s256};
use digest::Digest;
use md4::Md4;
use md5::Md5;
use ripemd::Ripemd160;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use sha_crypt::{password_hash::PasswordVerifier, ShaCrypt};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub mod crypto;
pub mod mutations;

pub const FORMATS: &[&str] = &[
    "md4", "md5", "ntlm", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha512_224", "sha512_256", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "ripemd160", "blake2b", "blake2s",
    "md5_pass_salt", "md5_salt_pass", "sha1_pass_salt", "sha1_salt_pass",
    "sha256_pass_salt", "sha256_salt_pass", "sha512_pass_salt", "sha512_salt_pass",
];

pub fn normalize_algorithm(input: &str) -> Result<&'static str> {
    let normalized = input.trim().to_ascii_lowercase();
    let compact = normalized.replace('-', "").replace('_', "").replace('/', "");
    let canonical = match compact.as_str() {
        "md4" => "md4",
        "md5" => "md5",
        "ntlm" => "ntlm",
        "sha1" => "sha1",
        "sha224" => "sha224",
        "sha256" => "sha256",
        "sha384" => "sha384",
        "sha512" => "sha512",
        "sha512224" => "sha512_224",
        "sha512256" => "sha512_256",
        "sha3224" => "sha3_224",
        "sha3256" => "sha3_256",
        "sha3384" => "sha3_384",
        "sha3512" => "sha3_512",
        "ripemd160" => "ripemd160",
        "blake2b" | "blake2b512" => "blake2b",
        "blake2s" | "blake2s256" => "blake2s",
        "md5passsalt" => "md5_pass_salt",
        "md5saltpass" => "md5_salt_pass",
        "sha1passsalt" => "sha1_pass_salt",
        "sha1saltpass" => "sha1_salt_pass",
        "sha256passsalt" => "sha256_pass_salt",
        "sha256saltpass" => "sha256_salt_pass",
        "sha512passsalt" => "sha512_pass_salt",
        "sha512saltpass" => "sha512_salt_pass",
        _ => return Err(anyhow!("unsupported Rust hash format: {input}")),
    };
    Ok(FORMATS.iter().copied().find(|item| *item == canonical).unwrap())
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

/// Compute one of the supported pass/salt concatenation formats.
/// The salt is supplied separately and is never silently defaulted.
pub fn salted_digest_hex(algorithm: &str, value: &str, salt: &str) -> Result<String> {
    let canonical = normalize_algorithm(algorithm)?;
    let (base, salt_first) = match canonical {
        "md5_pass_salt" => ("md5", false),
        "md5_salt_pass" => ("md5", true),
        "sha1_pass_salt" => ("sha1", false),
        "sha1_salt_pass" => ("sha1", true),
        "sha256_pass_salt" => ("sha256", false),
        "sha256_salt_pass" => ("sha256", true),
        "sha512_pass_salt" => ("sha512", false),
        "sha512_salt_pass" => ("sha512", true),
        _ => return Err(anyhow!("{canonical} is not a salted hash format")),
    };
    let mut input = Vec::with_capacity(value.len() + salt.len());
    if salt_first {
        input.extend_from_slice(salt.as_bytes());
        input.extend_from_slice(value.as_bytes());
    } else {
        input.extend_from_slice(value.as_bytes());
        input.extend_from_slice(salt.as_bytes());
    }
    digest_hex(base, &input)
}

pub fn verify_candidate(algorithm: &str, candidate: &str, target: &str) -> Result<bool> {
    let expected = target.trim().to_ascii_lowercase();
    Ok(digest_hex(algorithm, candidate.as_bytes())? == expected)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HashTarget {
    pub algorithm: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HashMatch {
    pub algorithm: String,
    pub target: String,
    pub candidate: String,
    pub candidate_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub matches: Vec<HashMatch>,
    pub unmatched: Vec<HashTarget>,
    pub attempts: usize,
    pub total_candidates: usize,
    pub elapsed_ms: u128,
    pub rate_hps: f64,
}

pub fn expected_hex_len(algorithm: &str) -> Result<usize> {
    let canonical = normalize_algorithm(algorithm)?;
    Ok(match canonical {
        "md4" | "md5" | "ntlm" | "md5_pass_salt" | "md5_salt_pass" => 32,
        "sha1" | "ripemd160" | "sha1_pass_salt" | "sha1_salt_pass" => 40,
        "sha224" | "sha512_224" | "sha3_224" => 56,
        "sha256" | "sha512_256" | "sha3_256" | "blake2s" | "sha256_pass_salt" | "sha256_salt_pass" => 64,
        "sha384" | "sha3_384" => 96,
        "sha512" | "sha3_512" | "blake2b" | "sha512_pass_salt" | "sha512_salt_pass" => 128,
        _ => unreachable!(),
    })
}

pub fn parse_hashlist(input: &str, default_algorithm: Option<&str>) -> Result<Vec<HashTarget>> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (algorithm, target) = if let Some((prefix, value)) = line.split_once(':') {
            (normalize_algorithm(prefix)?, value.trim())
        } else if let Some(fallback) = default_algorithm {
            (normalize_algorithm(fallback)?, line)
        } else {
            return Err(anyhow!("line {} has no algorithm prefix", line_number + 1));
        };
        if algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass") {
            return Err(anyhow!("salted formats require an explicit salt and are not yet supported by hashlist search"));
        }
        let target = target.to_ascii_lowercase();
        if target.len() != expected_hex_len(algorithm)? || !target.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("line {} contains an invalid {algorithm} digest", line_number + 1));
        }
        let item = HashTarget { algorithm: algorithm.to_string(), target };
        if seen.insert((item.algorithm.clone(), item.target.clone())) {
            targets.push(item);
        }
        if targets.len() > 100_000 {
            return Err(anyhow!("hashlist exceeds the 100,000-target limit"));
        }
    }
    if targets.is_empty() {
        return Err(anyhow!("hashlist contains no usable targets"));
    }
    Ok(targets)
}

pub fn search_hashlist(targets: &[HashTarget], words: &[String]) -> Result<SearchResult> {
    let started = Instant::now();
    let total = words.len();
    let mut unmatched: HashSet<(String, String)> = targets.iter()
        .map(|t| (t.algorithm.clone(), t.target.clone())).collect();
    let mut matches = Vec::new();
    let mut attempts = 0usize;

    for (index, candidate) in words.iter().enumerate() {
        if unmatched.is_empty() {
            break;
        }
        attempts += 1;
        let active_algorithms: HashSet<String> = unmatched.iter().map(|(a, _)| a.clone()).collect();
        let mut computed = HashMap::new();
        for algorithm in active_algorithms {
            computed.insert(algorithm.clone(), digest_hex(&algorithm, candidate.as_bytes())?);
        }
        let found: Vec<(String, String)> = unmatched.iter()
            .filter(|(algorithm, target)| computed.get(algorithm).map(|d| d == target).unwrap_or(false))
            .cloned().collect();
        for (algorithm, target) in found {
            unmatched.remove(&(algorithm.clone(), target.clone()));
            matches.push(HashMatch {
                algorithm, target, candidate: candidate.clone(), candidate_index: index,
            });
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else { 0.0 };
    let unmatched = unmatched.into_iter().map(|(algorithm, target)| HashTarget { algorithm, target }).collect();
    Ok(SearchResult {
        matches, unmatched, attempts, total_candidates: total,
        elapsed_ms: elapsed.as_millis(), rate_hps,
    })
}

/// Search a bounded candidate slice against one salted target.
pub fn search_salted_wordlist(
    algorithm: &str,
    target: &str,
    salt: &str,
    words: &[String],
) -> Result<SearchResult> {
    let canonical = normalize_algorithm(algorithm)?;
    if !(canonical.ends_with("_pass_salt") || canonical.ends_with("_salt_pass")) {
        return Err(anyhow!("{canonical} is not a salted hash format"));
    }
    let normalized_target = target.trim().to_ascii_lowercase();
    if normalized_target.len() != expected_hex_len(canonical)?
        || !normalized_target.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!("target is not a valid {canonical} digest"));
    }
    if salt.is_empty() {
        return Err(anyhow!("salt must not be empty"));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if salted_digest_hex(canonical, candidate, salt)? == normalized_target {
            matched = Some(HashMatch {
                algorithm: canonical.to_string(),
                target: normalized_target.clone(),
                candidate: candidate.clone(),
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 { attempts as f64 / elapsed.as_secs_f64() } else { 0.0 };
    let unmatched = if matched.is_some() { Vec::new() } else {
        vec![HashTarget { algorithm: canonical.to_string(), target: normalized_target }]
    };
    Ok(SearchResult {
        matches: matched.into_iter().collect(),
        unmatched,
        attempts,
        total_candidates: words.len(),
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
    })
}

/// Validate a modular bcrypt target and return its bounded work factor.
pub fn validate_bcrypt_target(target: &str) -> Result<u32> {
    let bytes = target.as_bytes();
    if bytes.len() != 60 || !target.is_ascii() {
        return Err(anyhow!("bcrypt target must be exactly 60 ASCII bytes"));
    }
    if !matches!(&target[..4], "$2a$" | "$2b$" | "$2x$" | "$2y$") {
        return Err(anyhow!("unsupported bcrypt version prefix"));
    }
    if bytes[6] != 36 {
        return Err(anyhow!("malformed bcrypt target"));
    }
    let cost = target[4..6].parse::<u32>()
        .map_err(|_| anyhow!("bcrypt cost must be a two-digit integer"))?;
    if !(4..=MAX_BCRYPT_COST).contains(&cost) {
        return Err(anyhow!("bcrypt cost must be between 4 and {MAX_BCRYPT_COST}"));
    }
    let valid_bcrypt64 = |byte: u8| byte.is_ascii_alphanumeric() || byte == 46 || byte == 47;
    if !bytes[7..].iter().copied().all(valid_bcrypt64) {
        return Err(anyhow!("bcrypt target contains invalid bcrypt-base64 characters"));
    }
    Ok(cost)
}

/// Verify one candidate against a validated bcrypt target.
pub fn verify_bcrypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_bcrypt_target(target)?;
    bcrypt::verify(candidate, target)
        .map_err(|error| anyhow!("invalid bcrypt target: {error}"))
}

/// Search one bcrypt target using a deliberately small candidate budget.
pub fn search_bcrypt_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_bcrypt_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!("bcrypt search is limited to {MAX_ADAPTIVE_CANDIDATES} candidates per run"));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if verify_bcrypt_candidate(candidate, target)? {
            matched = Some(HashMatch {
                algorithm: "bcrypt".to_string(),
                target: target.to_string(),
                candidate: candidate.clone(),
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 { attempts as f64 / elapsed.as_secs_f64() } else { 0.0 };
    let unmatched = if matched.is_some() { Vec::new() } else {
        vec![HashTarget { algorithm: "bcrypt".to_string(), target: target.to_string() }]
    };
    Ok(SearchResult {
        matches: matched.into_iter().collect(), unmatched, attempts,
        total_candidates: words.len(), elapsed_ms: elapsed.as_millis(), rate_hps,
    })
}

pub const MAX_SHA512CRYPT_ROUNDS: u32 = 1_000_000;
pub const MAX_PHPASS_ROUNDS: u32 = 13;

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

/// Compute the legacy LM hash using Passlib-compatible uppercase then CP437 encoding.
pub fn compute_lm_hash(password: &str) -> Result<String> {
    let uppercase = password.to_uppercase();
    let encoded = oem_cp::encode_string_checked(
        &uppercase,
        &oem_cp::code_table::ENCODING_TABLE_CP437,
    )
    .ok_or_else(|| anyhow!("LM password contains characters not representable in CP437"))?;

    let mut padded = [0u8; 14];
    let length = encoded.len().min(14);
    padded[..length].copy_from_slice(&encoded[..length]);

    let magic = *b"KGS!@#$%";
    let mut digest = [0u8; 16];
    for (index, chunk) in padded.chunks_exact(7).enumerate() {
        let key_bytes: [u8; 7] = chunk.try_into().expect("seven-byte LM key chunk");
        let key = lm_des_key(&key_bytes);
        let cipher = Des::new_from_slice(&key)
            .map_err(|error| anyhow!("invalid LM DES key: {error}"))?;
        let mut block = GenericArray::clone_from_slice(&magic);
        cipher.encrypt_block(&mut block);
        digest[index * 8..(index + 1) * 8].copy_from_slice(&block);
    }
    Ok(hex::encode(digest))
}

/// Validate a full LM hash or its first 16-hex-character half.
pub fn validate_lm_target(target: &str) -> Result<()> {
    if !matches!(target.len(), 16 | 32)
        || !target.is_ascii()
        || !target.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!("LM target must contain 16 or 32 hexadecimal characters"));
    }
    Ok(())
}

/// Verify a candidate against a full or first-half LM target.
pub fn verify_lm_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_lm_target(target)?;
    let full_digest = compute_lm_hash(candidate)?;
    Ok(full_digest[..target.len()].eq_ignore_ascii_case(target))
}

/// Search one LM target using the shared bounded adaptive candidate budget.
pub fn search_lm_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_lm_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!("LM search is limited to 128 candidates per run"));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if verify_lm_candidate(candidate, target)? {
            matched = Some(HashMatch {
                algorithm: "lm".to_string(),
                target: target.to_string(),
                candidate: candidate.clone(),
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matched.is_some() {
        Vec::new()
    } else {
        vec![HashTarget {
            algorithm: "lm".to_string(),
            target: target.to_string(),
        }]
    };
    Ok(SearchResult {
        matches: matched.into_iter().collect(),
        unmatched,
        attempts,
        total_candidates: words.len(),
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
    })
}



const PHPASS_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Validate a portable phpass target and return its logarithmic rounds.
pub fn validate_phpass_target(target: &str) -> Result<u32> {
    let bytes = target.as_bytes();
    if !target.is_ascii() || bytes.len() != 34 {
        return Err(anyhow!("phpass target must be exactly 34 ASCII bytes"));
    }
    if !bytes.starts_with(&[36, b'P', 36]) && !bytes.starts_with(&[36, b'H', 36]) {
        return Err(anyhow!("phpass target must use the portable P or H identifier"));
    }
    let cost_index = PHPASS_ALPHABET.iter()
        .position(|value| *value == bytes[3])
        .ok_or_else(|| anyhow!("phpass rounds character is invalid"))?;
    let rounds = cost_index as u32;
    if !(7..=MAX_PHPASS_ROUNDS).contains(&rounds) {
        return Err(anyhow!("phpass rounds must be between 7 and 13"));
    }
    let valid_crypt64 = |value: &[u8]| {
        value.iter().all(|byte| PHPASS_ALPHABET.contains(byte))
    };
    if !valid_crypt64(&bytes[4..12]) {
        return Err(anyhow!("phpass salt must contain eight crypt-base64 characters"));
    }
    if !valid_crypt64(&bytes[12..34]) {
        return Err(anyhow!("phpass checksum contains invalid crypt-base64 characters"));
    }
    Ok(rounds)
}

fn encode_phpass64(input: &[u8]) -> String {
    let mut output = String::with_capacity(22);
    let mut index = 0usize;
    while index < input.len() {
        let mut value = input[index] as u32;
        output.push(PHPASS_ALPHABET[(value & 0x3f) as usize] as char);
        if index + 1 < input.len() {
            value |= (input[index + 1] as u32) << 8;
        }
        output.push(PHPASS_ALPHABET[((value >> 6) & 0x3f) as usize] as char);
        if index + 1 < input.len() {
            if index + 2 < input.len() {
                value |= (input[index + 2] as u32) << 16;
            }
            output.push(PHPASS_ALPHABET[((value >> 12) & 0x3f) as usize] as char);
            if index + 2 < input.len() {
                output.push(PHPASS_ALPHABET[((value >> 18) & 0x3f) as usize] as char);
            }
        }
        index += 3;
    }
    output
}

/// Verify one candidate against a validated portable phpass target.
pub fn verify_phpass_candidate(candidate: &str, target: &str) -> Result<bool> {
    let rounds = validate_phpass_target(target)?;
    let salt = &target.as_bytes()[4..12];
    let mut initial = Md5::new();
    initial.update(salt);
    initial.update(candidate.as_bytes());
    let mut digest = initial.finalize().to_vec();

    for _ in 0..(1u32 << rounds) {
        let mut state = Md5::new();
        state.update(&digest);
        state.update(candidate.as_bytes());
        digest = state.finalize().to_vec();
    }
    Ok(encode_phpass64(&digest).as_bytes() == &target.as_bytes()[12..34])
}

/// Search one portable phpass target with the adaptive candidate budget.
pub fn search_phpass_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_phpass_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!("phpass search is limited to 128 candidates per run"));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if verify_phpass_candidate(candidate, target)? {
            matched = Some(HashMatch {
                algorithm: "phpass".to_string(),
                target: target.to_string(),
                candidate: candidate.clone(),
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matched.is_some() {
        Vec::new()
    } else {
        vec![HashTarget {
            algorithm: "phpass".to_string(),
            target: target.to_string(),
        }]
    };
    Ok(SearchResult {
        matches: matched.into_iter().collect(),
        unmatched,
        attempts,
        total_candidates: words.len(),
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
    })
}



/// Validate a SHA-512crypt Modular Crypt Format target and return its rounds.
pub fn validate_sha512crypt_target(target: &str) -> Result<u32> {
    if !target.is_ascii() || target.len() > 128 {
        return Err(anyhow!("sha512crypt target must be an ASCII MCF string no longer than 128 bytes"));
    }
    let delimiter = char::from(36);
    let fields: Vec<&str> = target.split(delimiter).collect();
    if fields.len() != 4 && fields.len() != 5 {
        return Err(anyhow!("malformed sha512crypt target"));
    }
    if fields[0] != "" || fields[1] != "6" {
        return Err(anyhow!("sha512crypt target must use algorithm identifier 6"));
    }

    let (rounds, salt, checksum) = if fields.len() == 5 {
        let value = fields[2]
            .strip_prefix("rounds=")
            .ok_or_else(|| anyhow!("invalid sha512crypt rounds field"))?;
        let rounds = value.parse::<u32>()
            .map_err(|_| anyhow!("sha512crypt rounds must be an integer"))?;
        (rounds, fields[3], fields[4])
    } else {
        (5_000, fields[2], fields[3])
    };

    if !(1_000..=MAX_SHA512CRYPT_ROUNDS).contains(&rounds) {
        return Err(anyhow!("sha512crypt rounds must be between 1,000 and 1,000,000"));
    }
    let valid_crypt64 = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'/'
            })
    };
    if salt.len() > 16 || !valid_crypt64(salt) {
        return Err(anyhow!("sha512crypt salt must contain 1 to 16 crypt-base64 characters"));
    }
    if checksum.len() != 86 || !valid_crypt64(checksum) {
        return Err(anyhow!("sha512crypt checksum must contain 86 crypt-base64 characters"));
    }
    Ok(rounds)
}

/// Verify one candidate against a validated SHA-512crypt target.
pub fn verify_sha512crypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_sha512crypt_target(target)?;
    Ok(ShaCrypt::SHA512.verify_password(candidate.as_bytes(), target).is_ok())
}

/// Search one SHA-512crypt target using the adaptive-format candidate budget.
pub fn search_sha512crypt_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_sha512crypt_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!("sha512crypt search is limited to 128 candidates per run"));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if verify_sha512crypt_candidate(candidate, target)? {
            matched = Some(HashMatch {
                algorithm: "sha512crypt".to_string(),
                target: target.to_string(),
                candidate: candidate.clone(),
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matched.is_some() {
        Vec::new()
    } else {
        vec![HashTarget {
            algorithm: "sha512crypt".to_string(),
            target: target.to_string(),
        }]
    };
    Ok(SearchResult {
        matches: matched.into_iter().collect(),
        unmatched,
        attempts,
        total_candidates: words.len(),
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
    })
}

pub const DEFAULT_CANDIDATE_BUDGET: usize = 1_000_000;
pub const MAX_CANDIDATE_BUDGET: usize = 10_000_000;
pub const MAX_ADAPTIVE_CANDIDATES: usize = 128;
pub const MAX_BCRYPT_COST: u32 = 12;

pub fn brute_force_keyspace_size(charset_size: usize, min_length: usize, max_length: usize) -> Result<usize> {
    if charset_size == 0 || charset_size > 32 {
        return Err(anyhow!("charset must contain between 1 and 32 characters"));
    }
    if min_length == 0 || min_length > max_length || max_length > 8 {
        return Err(anyhow!("candidate lengths must satisfy 1 <= min <= max <= 8"));
    }
    let mut total = 0usize;
    for length in min_length..=max_length {
        let count = charset_size.checked_pow(length as u32)
            .ok_or_else(|| anyhow!("candidate keyspace overflows this platform"))?;
        total = total.checked_add(count)
            .ok_or_else(|| anyhow!("candidate keyspace overflows this platform"))?;
    }
    Ok(total)
}

fn brute_force_candidate_at(
    mut offset: usize,
    charset: &[char],
    min_length: usize,
    max_length: usize,
) -> Result<String> {
    let radix = charset.len();
    for length in min_length..=max_length {
        let count = radix.checked_pow(length as u32)
            .ok_or_else(|| anyhow!("candidate keyspace overflows this platform"))?;
        if offset >= count {
            offset -= count;
            continue;
        }
        let mut candidate = vec![charset[0]; length];
        for position in (0..length).rev() {
            candidate[position] = charset[offset % radix];
            offset /= radix;
        }
        return Ok(candidate.into_iter().collect());
    }
    Err(anyhow!("candidate offset is outside the configured keyspace"))
}

pub fn search_bruteforce(
    algorithm: &str,
    target: &str,
    charset: &str,
    min_length: usize,
    max_length: usize,
    candidate_budget: usize,
) -> Result<SearchResult> {
    if candidate_budget == 0 || candidate_budget > MAX_CANDIDATE_BUDGET {
        return Err(anyhow!("candidate budget must be between 1 and 10,000,000"));
    }
    let algorithm = normalize_algorithm(algorithm)?;
    let characters: Vec<char> = charset.chars().collect();
    if characters.is_empty() || characters.len() > 32 {
        return Err(anyhow!("charset must contain between 1 and 32 characters"));
    }
    let unique: HashSet<char> = characters.iter().copied().collect();
    if unique.len() != characters.len() {
        return Err(anyhow!("charset must not contain duplicate characters"));
    }
    let total = brute_force_keyspace_size(characters.len(), min_length, max_length)?;
    if total > candidate_budget {
        return Err(anyhow!(
            "planned search exceeds the candidate budget ({total} > {candidate_budget})"
        ));
    }
    let parsed = parse_hashlist(&format!("{algorithm}:{target}"), None)?;
    let target = &parsed[0].target;
    let started = Instant::now();
    let mut attempts = 0usize;
    let mut matches = Vec::new();
    for index in 0..total {
        let candidate = brute_force_candidate_at(index, &characters, min_length, max_length)?;
        attempts += 1;
        if digest_hex(algorithm, candidate.as_bytes())? == *target {
            matches.push(HashMatch {
                algorithm: algorithm.to_string(),
                target: target.clone(),
                candidate,
                candidate_index: index,
            });
            break;
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matches.is_empty() {
        vec![parsed[0].clone()]
    } else {
        Vec::new()
    };
    Ok(SearchResult {
        matches,
        unmatched,
        attempts,
        total_candidates: total,
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identification {
    pub input: String,
    pub candidates: Vec<String>,
    pub ambiguous: bool,
}

pub fn identify_hash(input: &str) -> Identification {
    let value = input.trim();
    let candidates: Vec<String> = match value.len() {
        32 => vec!["md5", "ntlm", "md4"].into_iter().map(str::to_string).collect(),
        40 => vec!["sha1", "ripemd160"].into_iter().map(str::to_string).collect(),
        56 => vec!["sha224", "sha512_224", "sha3_224"].into_iter().map(str::to_string).collect(),
        64 => vec!["sha256", "sha512_256", "sha3_256", "blake2s"].into_iter().map(str::to_string).collect(),
        96 => vec!["sha384", "sha3_384"].into_iter().map(str::to_string).collect(),
        128 => vec!["sha512", "sha3_512", "blake2b"].into_iter().map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let valid_hex = !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit());
    let candidates = if valid_hex { candidates } else { Vec::new() };
    Identification { input: value.to_string(), ambiguous: candidates.len() > 1, candidates }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salted_formats_use_explicit_salt_and_expected_order() {
        #[derive(serde::Deserialize)]
        struct V { pass: String, salt: String }
        let v: V = serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        assert_eq!(salted_digest_hex("md5_pass_salt", &v.pass, &v.salt).unwrap(),
                   digest_hex("md5", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap());
        assert_eq!(salted_digest_hex("md5_salt_pass", &v.pass, &v.salt).unwrap(),
                   digest_hex("md5", format!("{}{}", v.salt, v.pass).as_bytes()).unwrap());
        assert_eq!(salted_digest_hex("sha1_pass_salt", &v.pass, &v.salt).unwrap(),
                   digest_hex("sha1", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap());
        assert_eq!(salted_digest_hex("sha256_salt_pass", &v.pass, &v.salt).unwrap(),
                   digest_hex("sha256", format!("{}{}", v.salt, v.pass).as_bytes()).unwrap());
        assert_eq!(salted_digest_hex("sha512_pass_salt", &v.pass, &v.salt).unwrap(),
                   digest_hex("sha512", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap());
        assert!(salted_digest_hex("sha256", &v.pass, &v.salt).is_err());
    }

    #[test]
    fn salted_wordlist_search_finds_candidate_and_reports_attempts() {
        #[derive(serde::Deserialize)]
        struct V { candidates: Vec<String>, pass: String, salt: String }
        let v: V = serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        let target = salted_digest_hex("sha256_pass_salt", &v.pass, &v.salt).unwrap();
        let result = search_salted_wordlist("sha256_pass_salt", &target, &v.salt, &v.candidates).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].candidate, v.pass);
        assert_eq!(result.matches[0].candidate_index, 1);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn salted_wordlist_search_validates_format_salt_and_target() {
        #[derive(serde::Deserialize)]
        struct V { candidate: String, md5_target: String, salt: String, invalid_target: String }
        let v: V = serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        let words = vec![v.candidate];
        assert!(search_salted_wordlist("md5", &v.md5_target, &v.salt, &words).is_err());
        assert!(search_salted_wordlist("md5_pass_salt", &v.invalid_target, &v.salt, &words).is_err());
        assert!(search_salted_wordlist("md5_pass_salt", &v.md5_target, "", &words).is_err());
    }

    #[test]
    fn salted_formats_are_normalized_and_report_base_digest_lengths() {
        assert_eq!(normalize_algorithm("MD5-PASS-SALT").unwrap(), "md5_pass_salt");
        assert_eq!(normalize_algorithm("sha1_salt_pass").unwrap(), "sha1_salt_pass");
        assert_eq!(expected_hex_len("md5_pass_salt").unwrap(), 32);
        assert_eq!(expected_hex_len("sha1_salt_pass").unwrap(), 40);
        assert_eq!(expected_hex_len("sha256_pass_salt").unwrap(), 64);
        assert_eq!(expected_hex_len("sha512_salt_pass").unwrap(), 128);
    }

    #[test]
    fn every_advertised_format_produces_a_well_formed_digest() {
        for algorithm in FORMATS {
            if algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass") {
                // Salted formats require an explicit salt and are tested separately.
                continue;
            }
            let digest = digest_hex(algorithm, b"hashcrypt-vector").unwrap();
            assert_eq!(
                digest.len(),
                expected_hex_len(algorithm).unwrap(),
                "unexpected digest length for {algorithm}"
            );
            assert!(
                digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "digest for {algorithm} must be hexadecimal"
            );
        }
    }

    #[test]
    fn candidate_verification_normalizes_target_case_and_algorithm_aliases() {
        let target = digest_hex("sha512_224", b"hashcrypt-vector").unwrap().to_ascii_uppercase();
        assert!(verify_candidate("SHA-512/224", "hashcrypt-vector", &target).unwrap());
        assert!(!verify_candidate("SHA-512/224", "different", &target).unwrap());
    }

    #[test]
    fn lm_known_vectors_and_partial_hash_verification_work() {
        #[derive(serde::Deserialize)]
        struct LmVectors {
            password: String,
            uppercase_password: String,
            password_hash: String,
            empty_password_hash: String,
            partial_hash: String,
            uppercase_hash: String,
            wrong_candidate: String,
        }
        let vectors: LmVectors = serde_json::from_str(include_str!("../tests/fixtures/lm-vectors.json"))
            .expect("LM test vectors must be valid JSON");
        assert_eq!(compute_lm_hash(&vectors.password).unwrap(), vectors.password_hash);
        assert_eq!(compute_lm_hash(&vectors.uppercase_password).unwrap(), vectors.password_hash);
        assert_eq!(compute_lm_hash("").unwrap(), vectors.empty_password_hash);
        assert!(verify_lm_candidate(&vectors.password, &vectors.partial_hash).unwrap());
        assert!(verify_lm_candidate(&vectors.password, &vectors.uppercase_hash).unwrap());
        assert!(!verify_lm_candidate(&vectors.wrong_candidate, &vectors.uppercase_hash).unwrap());
    }

    #[test]
    fn lm_dictionary_search_is_bounded_and_validates_targets() {
        #[derive(serde::Deserialize)]
        struct V { target: String, candidates: Vec<String>, invalid_targets: Vec<String>, oversized_candidate: String }
        let v: V = serde_json::from_str(include_str!("../tests/fixtures/lm-vectors.json")).unwrap();
        let result = search_lm_wordlist(&v.target, &v.candidates).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches[0].candidate, v.candidates[1]);
        assert_eq!(result.matches[0].candidate_index, 1);
        for invalid in &v.invalid_targets {
            assert!(validate_lm_target(invalid).is_err());
        }
        let oversized = vec![v.oversized_candidate; MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_lm_wordlist(&v.target, &oversized).is_err());
    }

    #[test]
    fn lm_rejects_passwords_not_representable_in_cp437() {
        #[derive(serde::Deserialize)]
        struct InvalidInput { password: String }
        let vector: InvalidInput = serde_json::from_str(
            include_str!("../tests/fixtures/lm-invalid-input.json")
        ).expect("LM invalid-input fixture must be valid JSON");
        assert!(compute_lm_hash(&vector.password).is_err());
    }

    #[test]
    fn phpass_known_vector_and_bounded_dictionary_search_work() {
        let delimiter = char::from(36);
        let target = format!("{delimiter}P{delimiter}8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1");
        assert_eq!(validate_phpass_target(&target).unwrap(), 10);
        assert!(verify_phpass_candidate("password", &target).unwrap());
        assert!(!verify_phpass_candidate("wrong", &target).unwrap());

        let phpbb_target = format!("{delimiter}H{delimiter}{}", &target[3..]);
        assert!(verify_phpass_candidate("password", &phpbb_target).unwrap());

        let words = vec!["wrong".to_string(), "password".to_string(), "later".to_string()];
        let result = search_phpass_wordlist(&target, &words).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches[0].candidate, "password");
        assert_eq!(result.matches[0].candidate_index, 1);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn phpass_rejects_malformed_targets_and_excessive_rounds() {
        let delimiter = char::from(36);
        let target = format!("{delimiter}P{delimiter}8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1");
        let too_many_rounds = format!("{delimiter}P{delimiter}C{}", &target[4..]);
        let malformed = [
            "not-a-phpass-hash".to_string(),
            format!("{delimiter}S{delimiter}{}", &target[3..]),
            too_many_rounds,
            format!("{delimiter}P{delimiter}8short{}", &target[12..]),
            format!("{delimiter}P{delimiter}8ohUJ.1sd{}", &"!".repeat(22)),
        ];
        for value in malformed {
            assert!(validate_phpass_target(&value).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn phpass_search_rejects_candidate_budget_overrun() {
        let delimiter = char::from(36);
        let target = format!("{delimiter}P{delimiter}8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1");
        let words = vec!["password".to_string(); MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_phpass_wordlist(&target, &words).is_err());
    }

    #[test]
    fn sha512crypt_validation_and_bounded_dictionary_search_work() {
        use sha_crypt::PasswordHasher;

        let generated = ShaCrypt::SHA512
            .hash_password_with_salt(b"hashcrypt-vector", b"test-salt")
            .unwrap();
        let target = generated.as_str();
        assert_eq!(validate_sha512crypt_target(target).unwrap(), 5_000);
        assert!(verify_sha512crypt_candidate("hashcrypt-vector", target).unwrap());
        assert!(!verify_sha512crypt_candidate("wrong", target).unwrap());

        let words = vec![
            "wrong".to_string(),
            "hashcrypt-vector".to_string(),
            "later".to_string(),
        ];
        let result = search_sha512crypt_wordlist(target, &words).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches[0].candidate, "hashcrypt-vector");
        assert_eq!(result.matches[0].candidate_index, 1);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn sha512crypt_rejects_malformed_targets_and_unsafe_rounds() {
        let delimiter = char::from(36);
        let checksum = "a".repeat(86);
        let malformed = [
            "not-a-sha512crypt-hash".to_string(),
            format!("{delimiter}5{delimiter}salt{delimiter}{checksum}"),
            format!("{delimiter}6{delimiter}{delimiter}{checksum}"),
            format!("{delimiter}6{delimiter}invalid salt{delimiter}{checksum}"),
            format!("{delimiter}6{delimiter}salt{delimiter}short"),
        ];
        for target in malformed {
            assert!(validate_sha512crypt_target(&target).is_err(), "accepted {target}");
        }

        let too_many_rounds = format!("{delimiter}6{delimiter}rounds=1000001{delimiter}salt{delimiter}{checksum}");
        assert!(validate_sha512crypt_target(&too_many_rounds).is_err());
        let too_few_rounds = format!("{delimiter}6{delimiter}rounds=999{delimiter}salt{delimiter}{checksum}");
        assert!(validate_sha512crypt_target(&too_few_rounds).is_err());
    }

    #[test]
    fn sha512crypt_search_rejects_candidate_budget_overrun() {
        use sha_crypt::PasswordHasher;
        let target = ShaCrypt::SHA512
            .hash_password_with_salt(b"candidate", b"test-salt")
            .unwrap();
        let words = vec!["candidate".to_string(); MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_sha512crypt_wordlist(target.as_str(), &words).is_err());
    }

    #[test]
    fn bcrypt_validation_and_bounded_dictionary_search_work() {
        let target = bcrypt::hash("hashcrypt-vector", 4).unwrap();
        assert_eq!(validate_bcrypt_target(&target).unwrap(), 4);
        let words = vec!["wrong".to_string(), "hashcrypt-vector".to_string(), "later".to_string()];
        let result = search_bcrypt_wordlist(&target, &words).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches[0].candidate, "hashcrypt-vector");
        assert_eq!(result.matches[0].candidate_index, 1);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn bcrypt_accepts_supported_prefix_labels_and_rejects_unsafe_costs() {
        let target = bcrypt::hash("prefix-vector", 4).unwrap();
        for prefix in ["$2a$", "$2b$", "$2x$", "$2y$"] {
            let variant = format!("{prefix}{}", &target[4..]);
            assert!(verify_bcrypt_candidate("prefix-vector", &variant).unwrap());
        }
        let high_cost = format!("$2b$13${}", &target[7..]);
        assert!(validate_bcrypt_target(&high_cost).is_err());
        assert!(validate_bcrypt_target("not-a-bcrypt-hash").is_err());
    }

    #[test]
    fn bcrypt_search_rejects_candidate_budget_overrun() {
        let target = bcrypt::hash("candidate", 4).unwrap();
        let words = vec!["candidate".to_string(); MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_bcrypt_wordlist(&target, &words).is_err());
    }
    #[test]
    fn known_digest_vectors_match() {
        assert_eq!(digest_hex("md5", b"password").unwrap(), "5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(digest_hex("sha1", b"password").unwrap(), "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8");
        assert_eq!(digest_hex("sha256", b"password").unwrap(), "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8");
        assert_eq!(digest_hex("ntlm", b"password").unwrap(), "8846f7eaee8fb117ad06bdd830b7586c");
        assert_eq!(digest_hex("ripemd160", b"password").unwrap(), "2c08e8f5884750a7b99f6f2f342fc638db25ff31");
    }

    #[test]
    fn aliases_and_format_lengths_are_stable() {
        assert_eq!(normalize_algorithm("SHA-512/224").unwrap(), "sha512_224");
        assert_eq!(expected_hex_len("sha3-256").unwrap(), 64);
        assert!(normalize_algorithm("unknown").is_err());
    }

    #[test]
    fn brute_force_search_is_bounded_and_finds_candidates() {
        let target = digest_hex("md5", b"cab").unwrap();
        let result = search_bruteforce("md5", &target, "abc", 1, 3, 39).unwrap();
        assert_eq!(result.matches[0].candidate, "cab");
        assert!(result.attempts <= result.total_candidates);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn brute_force_rejects_duplicate_charsets_and_budget_overruns() {
        let target = digest_hex("md5", b"a").unwrap();
        assert!(search_bruteforce("md5", &target, "aab", 1, 2, 20).is_err());
        assert!(search_bruteforce("md5", &target, "ab", 1, 3, 10).is_err());
        assert!(brute_force_keyspace_size(33, 1, 2).is_err());
    }

    #[test]
    fn mixed_hashlist_parser_deduplicates_and_validates() {
        let md5 = digest_hex("md5", b"alpha").unwrap();
        let sha = digest_hex("sha256", b"beta").unwrap();
        let input = format!("md5:{md5}\nsha256:{sha}\nmd5:{md5}\n");
        let targets = parse_hashlist(&input, None).unwrap();
        assert_eq!(targets.len(), 2);
        let result = search_hashlist(&targets, &["alpha".into(), "beta".into()]);
        let result = result.unwrap();
        assert_eq!(result.matches.len(), 2);
        assert!(result.unmatched.is_empty());
    }
    #[test]
    fn shared_python_rust_digest_parity_vectors() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/hash-digests.json"))
                .expect("shared digest fixture must be valid JSON");
        assert_eq!(fixture["schema_version"], 1);

        let raw = fixture["raw"].as_array().expect("raw vectors array");
        assert!(raw.len() >= 16, "raw vector coverage unexpectedly small");
        for vector in raw {
            let algorithm = vector["algorithm"].as_str().expect("algorithm");
            let password = vector["password"].as_str().expect("password");
            let expected = vector["digest"].as_str().expect("digest");
            assert_eq!(
                digest_hex(algorithm, password.as_bytes()).unwrap(),
                expected,
                "raw digest parity failed for {algorithm}"
            );
        }

        let salted = fixture["salted"].as_array().expect("salted vectors array");
        assert_eq!(salted.len(), 8, "all explicit salt-order variants must be covered");
        for vector in salted {
            let algorithm = vector["algorithm"].as_str().expect("algorithm");
            let password = vector["password"].as_str().expect("password");
            let salt = vector["salt"].as_str().expect("salt");
            let expected = vector["digest"].as_str().expect("digest");
            assert_eq!(
                salted_digest_hex(algorithm, password, salt).unwrap(),
                expected,
                "salted digest parity failed for {algorithm}"
            );
        }

        let adaptive = fixture["adaptive"].as_array().expect("adaptive vectors array");
        assert_eq!(adaptive.len(), 4, "LM, PHPass, bcrypt, and SHA-512crypt vectors must be covered");
        for vector in adaptive {
            let algorithm = vector["algorithm"].as_str().expect("algorithm");
            let password = vector["password"].as_str().expect("password");
            let target = vector["target"].as_str().expect("target");
            let verified = match algorithm {
                "lm" => verify_lm_candidate(password, target).unwrap(),
                "phpass" => verify_phpass_candidate(password, target).unwrap(),
                "bcrypt" => verify_bcrypt_candidate(password, target).unwrap(),
                "sha512crypt" => verify_sha512crypt_candidate(password, target).unwrap(),
                other => panic!("unexpected shared adaptive vector: {other}"),
            };
            assert!(verified, "adaptive known-answer vector failed for {algorithm}");
        }
    }

}