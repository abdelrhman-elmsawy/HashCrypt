use anyhow::{anyhow, Result};
use digest::Digest;
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha_crypt::{password_hash::PasswordVerifier, ShaCrypt};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub mod crypto;
mod encoded;
mod legacy_hash_compat;
/// Legacy digest entry points for compatibility and offline hash-format analysis only.
///
/// **Security warning:** MD4, MD5, SHA-1, RIPEMD-160, and LM are weak legacy
/// algorithms. Their outputs must never be used for password storage, authentication,
/// signatures, integrity protection, or newly generated security tokens. Use
/// `crypto` for security-sensitive storage and encryption.
pub use legacy_hash_compat::{compute_lm_hash, digest_hex};
pub mod mutations;

pub const FORMATS: &[&str] = &[
    "md4",
    "md5",
    "ntlm",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha512_224",
    "sha512_256",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "ripemd160",
    "blake2b",
    "blake2s",
    "md5_pass_salt",
    "md5_salt_pass",
    "sha1_pass_salt",
    "sha1_salt_pass",
    "sha256_pass_salt",
    "sha256_salt_pass",
    "sha512_pass_salt",
    "sha512_salt_pass",
];

pub const ADAPTIVE_FORMATS: &[&str] = &[
    "bcrypt",
    "md5crypt",
    "sha256crypt",
    "sha512crypt",
    "phpass",
    "lm",
];
pub const ENCODED_FORMATS: &[&str] = &[
    "joomla_md5",
    "django_sha1",
    "django_pbkdf2_sha256",
    "django_pbkdf2_sha1",
    "pbkdf2_sha1",
    "pbkdf2_sha256",
    "pbkdf2_sha512",
    "drupal7",
    "aspnet_identity_v3",
    "netntlmv1",
    "netntlmv2",
    "wpa_pmkid",
    "wpa_eapol",
    "krb5tgs",
    "krb5asrep",
    "scrypt",
    "argon2",
];

pub fn normalize_algorithm(input: &str) -> Result<&'static str> {
    let normalized = input.trim().to_ascii_lowercase();
    let compact = normalized
        .replace('-', "")
        .replace('_', "")
        .replace('/', "")
        .replace(' ', "");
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
        "bcrypt" => "bcrypt",
        "md5crypt" => "md5crypt",
        "sha256crypt" => "sha256crypt",
        "sha512crypt" => "sha512crypt",
        "phpass" => "phpass",
        "lm" => "lm",
        "joomlamd5" => "joomla_md5",
        "scrypt" => "scrypt",
        "argon2" | "argon2id" | "argon2i" | "argon2d" => "argon2",
        "djangosha1" => "django_sha1",
        "djangopbkdf2sha256" => "django_pbkdf2_sha256",
        "djangopbkdf2sha1" => "django_pbkdf2_sha1",
        "pbkdf2" | "pbkdf2sha1" | "pbkdf2hmacsha1" => "pbkdf2_sha1",
        "pbkdf2sha256" | "pbkdf2hmacsha256" => "pbkdf2_sha256",
        "pbkdf2sha512" | "pbkdf2hmacsha512" => "pbkdf2_sha512",
        "drupal7" => "drupal7",
        "aspnetidentityv3" => "aspnet_identity_v3",
        "netntlmv1" => "netntlmv1",
        "netntlmv2" => "netntlmv2",
        "wpapmkid" => "wpa_pmkid",
        "wpaeapol" | "wpaeapol22000" => "wpa_eapol",
        "krb5tgs" | "kerberos5tgsrep" => "krb5tgs",
        "krb5asrep" | "kerberos5asrep" => "krb5asrep",
        _ => return Err(anyhow!("unsupported Rust hash format: {input}")),
    };
    FORMATS
        .iter()
        .chain(ADAPTIVE_FORMATS.iter())
        .chain(ENCODED_FORMATS.iter())
        .copied()
        .find(|item| *item == canonical)
        .ok_or_else(|| anyhow!("unsupported Rust hash format: {input}"))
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

pub fn validate_encoded_target(algorithm: &str, target: &str) -> Result<()> {
    let canonical = normalize_algorithm(algorithm)?;
    if !ENCODED_FORMATS.contains(&canonical) {
        return Err(anyhow!("format is not an encoded candidate-search format"));
    }
    encoded::validate_target(canonical, target)
}

pub fn verify_candidate(algorithm: &str, candidate: &str, target: &str) -> Result<bool> {
    let canonical = normalize_algorithm(algorithm)?;
    let target = target.trim();
    if canonical.ends_with("_pass_salt") || canonical.ends_with("_salt_pass") {
        let (salt, expected) = target
            .split_once(':')
            .ok_or_else(|| anyhow!("salted target must use salt:digest syntax"))?;
        if salt.is_empty()
            || expected.len() != expected_hex_len(canonical)?
            || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Ok(false);
        }
        return Ok(salted_digest_hex(canonical, candidate, salt)? == expected.to_ascii_lowercase());
    }
    match canonical {
        "bcrypt" => verify_bcrypt_candidate(candidate, target),
        "md5crypt" => verify_md5crypt_candidate(candidate, target),
        "sha256crypt" => verify_sha256crypt_candidate(candidate, target),
        "sha512crypt" => verify_sha512crypt_candidate(candidate, target),
        "phpass" => verify_phpass_candidate(candidate, target),
        "lm" => verify_lm_candidate(candidate, target),
        algorithm if ENCODED_FORMATS.contains(&algorithm) => {
            encoded::verify_candidate(algorithm, candidate, target)
        }
        _ => Ok(digest_hex(canonical, candidate.as_bytes())? == target.to_ascii_lowercase()),
    }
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
        "sha256" | "sha512_256" | "sha3_256" | "blake2s" | "sha256_pass_salt"
        | "sha256_salt_pass" => 64,
        "sha384" | "sha3_384" => 96,
        "sha512" | "sha3_512" | "blake2b" | "sha512_pass_salt" | "sha512_salt_pass" => 128,
        "bcrypt" | "md5crypt" | "sha256crypt" | "sha512crypt" | "phpass" | "lm" => {
            return Err(anyhow!(
                "{canonical} uses an encoded target, not a fixed-length digest"
            ))
        }
        "joomla_md5"
        | "django_sha1"
        | "django_pbkdf2_sha256"
        | "django_pbkdf2_sha1"
        | "pbkdf2_sha1"
        | "pbkdf2_sha256"
        | "pbkdf2_sha512"
        | "drupal7"
        | "aspnet_identity_v3"
        | "netntlmv1"
        | "netntlmv2"
        | "wpa_pmkid"
        | "wpa_eapol"
        | "scrypt"
        | "argon2" => {
            return Err(anyhow!(
                "{canonical} uses a structured target, not a fixed-length digest"
            ))
        }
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
        let is_salted = algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass");
        let is_adaptive = ADAPTIVE_FORMATS.contains(&algorithm);
        let is_encoded = ENCODED_FORMATS.contains(&algorithm);
        let target = if is_salted {
            let (salt, digest) = target.split_once(':').ok_or_else(|| {
                anyhow!(
                    "line {} requires salt:digest syntax for {algorithm}",
                    line_number + 1
                )
            })?;
            if salt.is_empty()
                || digest.len() != expected_hex_len(algorithm)?
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(anyhow!(
                    "line {} contains an invalid salted {algorithm} target",
                    line_number + 1
                ));
            }
            format!("{salt}:{}", digest.to_ascii_lowercase())
        } else if is_encoded {
            encoded::validate_target(algorithm, target)?;
            target.to_string()
        } else if is_adaptive {
            match algorithm {
                "bcrypt" => {
                    validate_bcrypt_target(target)?;
                }
                "md5crypt" => {
                    validate_md5crypt_target(target)?;
                }
                "sha256crypt" => {
                    validate_sha256crypt_target(target)?;
                }
                "sha512crypt" => {
                    validate_sha512crypt_target(target)?;
                }
                "phpass" => {
                    validate_phpass_target(target)?;
                }
                "lm" => {
                    validate_lm_target(target)?;
                }
                _ => unreachable!(),
            }
            target.to_string()
        } else {
            let normalized = target.to_ascii_lowercase();
            if normalized.len() != expected_hex_len(algorithm)?
                || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(anyhow!(
                    "line {} contains an invalid {algorithm} digest",
                    line_number + 1
                ));
            }
            normalized
        };
        let item = HashTarget {
            algorithm: algorithm.to_string(),
            target,
        };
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
    let has_salted = targets.iter().any(|target| {
        target.algorithm.ends_with("_pass_salt") || target.algorithm.ends_with("_salt_pass")
    });
    let has_adaptive = targets
        .iter()
        .any(|target| ADAPTIVE_FORMATS.contains(&target.algorithm.as_str()));
    let has_encoded = targets
        .iter()
        .any(|target| ENCODED_FORMATS.contains(&target.algorithm.as_str()));
    if has_salted && targets.len() > 128 {
        return Err(anyhow!(
            "salted hashlist search is limited to 128 targets per run"
        ));
    }
    if has_adaptive
        && (targets.len() > MAX_ADAPTIVE_CANDIDATES || words.len() > MAX_ADAPTIVE_CANDIDATES)
    {
        return Err(anyhow!(
            "adaptive hashlist search is limited to 128 targets and candidates"
        ));
    }
    if has_encoded
        && (targets.len() > MAX_ADAPTIVE_CANDIDATES || words.len() > MAX_ADAPTIVE_CANDIDATES)
    {
        return Err(anyhow!(
            "encoded hashlist search is limited to 128 targets and candidates"
        ));
    }
    let started = Instant::now();
    let total = words.len();
    let mut unmatched: HashSet<(String, String)> = targets
        .iter()
        .map(|t| (t.algorithm.clone(), t.target.clone()))
        .collect();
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
            if algorithm.ends_with("_pass_salt")
                || algorithm.ends_with("_salt_pass")
                || ADAPTIVE_FORMATS.contains(&algorithm.as_str())
                || ENCODED_FORMATS.contains(&algorithm.as_str())
            {
                continue;
            }
            computed.insert(
                algorithm.clone(),
                digest_hex(&algorithm, candidate.as_bytes())?,
            );
        }
        let mut found = Vec::new();
        for (algorithm, target) in &unmatched {
            let matched = if algorithm.ends_with("_pass_salt")
                || algorithm.ends_with("_salt_pass")
                || ADAPTIVE_FORMATS.contains(&algorithm.as_str())
                || ENCODED_FORMATS.contains(&algorithm.as_str())
            {
                verify_candidate(algorithm, candidate, target)?
            } else {
                computed
                    .get(algorithm)
                    .map(|digest| digest == target)
                    .unwrap_or(false)
            };
            if matched {
                found.push((algorithm.clone(), target.clone()));
            }
        }
        for (algorithm, target) in found {
            unmatched.remove(&(algorithm.clone(), target.clone()));
            matches.push(HashMatch {
                algorithm,
                target,
                candidate: candidate.clone(),
                candidate_index: index,
            });
        }
    }
    let elapsed = started.elapsed();
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = unmatched
        .into_iter()
        .map(|(algorithm, target)| HashTarget { algorithm, target })
        .collect();
    Ok(SearchResult {
        matches,
        unmatched,
        attempts,
        total_candidates: total,
        elapsed_ms: elapsed.as_millis(),
        rate_hps,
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
        || !normalized_target
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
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
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matched.is_some() {
        Vec::new()
    } else {
        vec![HashTarget {
            algorithm: canonical.to_string(),
            target: normalized_target,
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
    let cost = target[4..6]
        .parse::<u32>()
        .map_err(|_| anyhow!("bcrypt cost must be a two-digit integer"))?;
    if !(4..=MAX_BCRYPT_COST).contains(&cost) {
        return Err(anyhow!(
            "bcrypt cost must be between 4 and {MAX_BCRYPT_COST}"
        ));
    }
    let valid_bcrypt64 = |byte: u8| byte.is_ascii_alphanumeric() || byte == 46 || byte == 47;
    if !bytes[7..].iter().copied().all(valid_bcrypt64) {
        return Err(anyhow!(
            "bcrypt target contains invalid bcrypt-base64 characters"
        ));
    }
    Ok(cost)
}

/// Verify one candidate against a validated bcrypt target.
pub fn verify_bcrypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_bcrypt_target(target)?;
    bcrypt::verify(candidate, target).map_err(|error| anyhow!("invalid bcrypt target: {error}"))
}

/// Search one bcrypt target using a deliberately small candidate budget.
pub fn search_bcrypt_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_bcrypt_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!(
            "bcrypt search is limited to {MAX_ADAPTIVE_CANDIDATES} candidates per run"
        ));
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
    let rate_hps = if elapsed.as_secs_f64() > 0.0 {
        attempts as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let unmatched = if matched.is_some() {
        Vec::new()
    } else {
        vec![HashTarget {
            algorithm: "bcrypt".to_string(),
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

pub const MAX_SHA512CRYPT_ROUNDS: u32 = 1_000_000;
pub const MAX_PHPASS_ROUNDS: u32 = 13;

/// Validate a full LM hash or its first 16-hex-character half.
pub fn validate_lm_target(target: &str) -> Result<()> {
    if !matches!(target.len(), 16 | 32)
        || !target.is_ascii()
        || !target.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!(
            "LM target must contain 16 or 32 hexadecimal characters"
        ));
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
        return Err(anyhow!(
            "phpass target must use the portable P or H identifier"
        ));
    }
    let cost_index = PHPASS_ALPHABET
        .iter()
        .position(|value| *value == bytes[3])
        .ok_or_else(|| anyhow!("phpass rounds character is invalid"))?;
    let rounds = cost_index as u32;
    if !(7..=MAX_PHPASS_ROUNDS).contains(&rounds) {
        return Err(anyhow!("phpass rounds must be between 7 and 13"));
    }
    let valid_crypt64 = |value: &[u8]| value.iter().all(|byte| PHPASS_ALPHABET.contains(byte));
    if !valid_crypt64(&bytes[4..12]) {
        return Err(anyhow!(
            "phpass salt must contain eight crypt-base64 characters"
        ));
    }
    if !valid_crypt64(&bytes[12..34]) {
        return Err(anyhow!(
            "phpass checksum contains invalid crypt-base64 characters"
        ));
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
        return Err(anyhow!(
            "phpass search is limited to 128 candidates per run"
        ));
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

const MD5CRYPT_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Validate a Unix MD5-crypt ($1$) Modular Crypt Format target.
pub fn validate_md5crypt_target(target: &str) -> Result<()> {
    if !target.is_ascii() || target.len() > 34 {
        return Err(anyhow!(
            "md5crypt target must be an ASCII MCF string no longer than 34 bytes"
        ));
    }
    let fields: Vec<&str> = target.split('$').collect();
    if fields.len() != 4 || fields[0] != "" || fields[1] != "1" {
        return Err(anyhow!(
            "md5crypt target must use the $1$salt$checksum format"
        ));
    }
    let salt = fields[2];
    let checksum = fields[3];
    let valid_crypt64 = |value: &str| value.bytes().all(|byte| MD5CRYPT_ALPHABET.contains(&byte));
    if salt.len() > 8 || !valid_crypt64(salt) {
        return Err(anyhow!(
            "md5crypt salt must contain at most 8 crypt-base64 characters"
        ));
    }
    if checksum.len() != 22 || !valid_crypt64(checksum) {
        return Err(anyhow!(
            "md5crypt checksum must contain 22 crypt-base64 characters"
        ));
    }
    Ok(())
}

fn md5crypt_encode_24bit(first: u8, second: u8, third: u8, count: usize, output: &mut String) {
    let mut value = ((first as u32) << 16) | ((second as u32) << 8) | third as u32;
    for _ in 0..count {
        output.push(MD5CRYPT_ALPHABET[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
}

fn md5crypt_checksum(password: &[u8], salt: &[u8]) -> String {
    let mut initial = Md5::new();
    initial.update(password);
    initial.update(b"$1$");
    initial.update(salt);

    let mut alternate = Md5::new();
    alternate.update(password);
    alternate.update(salt);
    alternate.update(password);
    let alternate_digest = alternate.finalize();

    let mut remaining = password.len();
    while remaining > 16 {
        initial.update(alternate_digest.as_slice());
        remaining -= 16;
    }
    initial.update(&alternate_digest[..remaining]);

    let mut length = password.len();
    while length > 0 {
        if length & 1 == 1 {
            initial.update([0]);
        } else if let Some(first) = password.first() {
            initial.update([*first]);
        }
        length >>= 1;
    }
    let mut digest = initial.finalize().to_vec();

    for round in 0..1_000 {
        let mut context = Md5::new();
        if round & 1 == 1 {
            context.update(password);
        } else {
            context.update(&digest);
        }
        if round % 3 != 0 {
            context.update(salt);
        }
        if round % 7 != 0 {
            context.update(password);
        }
        if round & 1 == 1 {
            context.update(&digest);
        } else {
            context.update(password);
        }
        digest = context.finalize().to_vec();
    }

    let mut checksum = String::with_capacity(22);
    md5crypt_encode_24bit(digest[0], digest[6], digest[12], 4, &mut checksum);
    md5crypt_encode_24bit(digest[1], digest[7], digest[13], 4, &mut checksum);
    md5crypt_encode_24bit(digest[2], digest[8], digest[14], 4, &mut checksum);
    md5crypt_encode_24bit(digest[3], digest[9], digest[15], 4, &mut checksum);
    md5crypt_encode_24bit(digest[4], digest[10], digest[5], 4, &mut checksum);
    md5crypt_encode_24bit(0, 0, digest[11], 2, &mut checksum);
    checksum
}

/// Verify one candidate against a validated Unix MD5-crypt target.
pub fn verify_md5crypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_md5crypt_target(target)?;
    if candidate.len() > 512 {
        return Ok(false);
    }
    let fields: Vec<&str> = target.split('$').collect();
    let actual = md5crypt_checksum(candidate.as_bytes(), fields[2].as_bytes());
    let expected = fields[3].as_bytes();
    Ok(actual.len() == expected.len()
        && actual
            .as_bytes()
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (a, b)| diff | (*a ^ *b))
            == 0)
}

/// Search one MD5-crypt target using the bounded adaptive candidate budget.
pub fn search_md5crypt_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_md5crypt_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!(
            "md5crypt search is limited to 128 candidates per run"
        ));
    }
    let started = Instant::now();
    let mut matched = None;
    let mut attempts = 0usize;
    for (index, candidate) in words.iter().enumerate() {
        attempts += 1;
        if verify_md5crypt_candidate(candidate, target)? {
            matched = Some(HashMatch {
                algorithm: "md5crypt".to_string(),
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
            algorithm: "md5crypt".to_string(),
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

/// Validate a SHA-256crypt Modular Crypt Format target and return its rounds.
pub fn validate_sha256crypt_target(target: &str) -> Result<u32> {
    if !target.is_ascii() || target.len() > 128 {
        return Err(anyhow!(
            "sha256crypt target must be an ASCII MCF string no longer than 128 bytes"
        ));
    }
    let fields: Vec<&str> = target.split('$').collect();
    if fields.len() != 4 && fields.len() != 5 {
        return Err(anyhow!("malformed sha256crypt target"));
    }
    if fields[0] != "" || fields[1] != "5" {
        return Err(anyhow!(
            "sha256crypt target must use algorithm identifier 5"
        ));
    }
    let (rounds, salt, checksum) = if fields.len() == 5 {
        let value = fields[2]
            .strip_prefix("rounds=")
            .ok_or_else(|| anyhow!("invalid sha256crypt rounds field"))?;
        let rounds = value
            .parse::<u32>()
            .map_err(|_| anyhow!("sha256crypt rounds must be an integer"))?;
        (rounds, fields[3], fields[4])
    } else {
        (5_000, fields[2], fields[3])
    };
    if !(1_000..=1_000_000).contains(&rounds) {
        return Err(anyhow!(
            "sha256crypt rounds must be between 1,000 and 1,000,000"
        ));
    }
    let valid_crypt64 = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'/')
    };
    if !(1..=16).contains(&salt.len()) || !valid_crypt64(salt) {
        return Err(anyhow!(
            "sha256crypt salt must contain 1 to 16 crypt-base64 characters"
        ));
    }
    if checksum.len() != 43 || !valid_crypt64(checksum) {
        return Err(anyhow!(
            "sha256crypt checksum must contain 43 crypt-base64 characters"
        ));
    }
    Ok(rounds)
}

/// Verify one candidate against a validated SHA-256crypt target.
pub fn verify_sha256crypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_sha256crypt_target(target)?;
    if candidate.len() > 512 {
        return Ok(false);
    }
    Ok(ShaCrypt::SHA256
        .verify_password(candidate.as_bytes(), target)
        .is_ok())
}

/// Validate a SHA-512crypt Modular Crypt Format target and return its rounds.
pub fn validate_sha512crypt_target(target: &str) -> Result<u32> {
    if !target.is_ascii() || target.len() > 128 {
        return Err(anyhow!(
            "sha512crypt target must be an ASCII MCF string no longer than 128 bytes"
        ));
    }
    let delimiter = char::from(36);
    let fields: Vec<&str> = target.split(delimiter).collect();
    if fields.len() != 4 && fields.len() != 5 {
        return Err(anyhow!("malformed sha512crypt target"));
    }
    if fields[0] != "" || fields[1] != "6" {
        return Err(anyhow!(
            "sha512crypt target must use algorithm identifier 6"
        ));
    }

    let (rounds, salt, checksum) = if fields.len() == 5 {
        let value = fields[2]
            .strip_prefix("rounds=")
            .ok_or_else(|| anyhow!("invalid sha512crypt rounds field"))?;
        let rounds = value
            .parse::<u32>()
            .map_err(|_| anyhow!("sha512crypt rounds must be an integer"))?;
        (rounds, fields[3], fields[4])
    } else {
        (5_000, fields[2], fields[3])
    };

    if !(1_000..=MAX_SHA512CRYPT_ROUNDS).contains(&rounds) {
        return Err(anyhow!(
            "sha512crypt rounds must be between 1,000 and 1,000,000"
        ));
    }
    let valid_crypt64 = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'/')
    };
    if salt.len() > 16 || !valid_crypt64(salt) {
        return Err(anyhow!(
            "sha512crypt salt must contain 1 to 16 crypt-base64 characters"
        ));
    }
    if checksum.len() != 86 || !valid_crypt64(checksum) {
        return Err(anyhow!(
            "sha512crypt checksum must contain 86 crypt-base64 characters"
        ));
    }
    Ok(rounds)
}

/// Verify one candidate against a validated SHA-512crypt target.
pub fn verify_sha512crypt_candidate(candidate: &str, target: &str) -> Result<bool> {
    validate_sha512crypt_target(target)?;
    Ok(ShaCrypt::SHA512
        .verify_password(candidate.as_bytes(), target)
        .is_ok())
}

/// Search one SHA-512crypt target using the adaptive-format candidate budget.
pub fn search_sha512crypt_wordlist(target: &str, words: &[String]) -> Result<SearchResult> {
    validate_sha512crypt_target(target)?;
    if words.len() > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!(
            "sha512crypt search is limited to 128 candidates per run"
        ));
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

pub fn brute_force_keyspace_size(
    charset_size: usize,
    min_length: usize,
    max_length: usize,
) -> Result<usize> {
    if charset_size == 0 || charset_size > 32 {
        return Err(anyhow!("charset must contain between 1 and 32 characters"));
    }
    if min_length == 0 || min_length > max_length || max_length > 8 {
        return Err(anyhow!(
            "candidate lengths must satisfy 1 <= min <= max <= 8"
        ));
    }
    let mut total = 0usize;
    for length in min_length..=max_length {
        let count = charset_size
            .checked_pow(length as u32)
            .ok_or_else(|| anyhow!("candidate keyspace overflows this platform"))?;
        total = total
            .checked_add(count)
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
        let count = radix
            .checked_pow(length as u32)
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
    Err(anyhow!(
        "candidate offset is outside the configured keyspace"
    ))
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
    if ADAPTIVE_FORMATS.contains(&algorithm) && total > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!(
            "adaptive brute-force search is limited to {MAX_ADAPTIVE_CANDIDATES} candidates"
        ));
    }
    if ENCODED_FORMATS.contains(&algorithm) && total > MAX_ADAPTIVE_CANDIDATES {
        return Err(anyhow!(
            "encoded brute-force search is limited to {MAX_ADAPTIVE_CANDIDATES} candidates"
        ));
    }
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
        if verify_candidate(algorithm, &candidate, target)? {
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
        32 => vec!["md5", "ntlm", "md4"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        40 => vec!["sha1", "ripemd160"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        56 => vec!["sha224", "sha512_224", "sha3_224"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        64 => vec!["sha256", "sha512_256", "sha3_256", "blake2s"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        96 => vec!["sha384", "sha3_384"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        128 => vec!["sha512", "sha3_512", "blake2b"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    let valid_hex = !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit());
    let candidates = if valid_hex { candidates } else { Vec::new() };
    Identification {
        input: value.to_string(),
        ambiguous: candidates.len() > 1,
        candidates,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_test_token(length: usize) -> String {
        use rand::distr::{Alphanumeric, SampleString};
        Alphanumeric.sample_string(&mut rand::rng(), length)
    }

    fn random_bruteforce_candidate() -> String {
        use rand::RngExt;
        let mut rng = rand::rng();
        (0..2)
            .map(|_| {
                if rng.random_range(0..2) == 0 {
                    'a'
                } else {
                    'b'
                }
            })
            .collect()
    }

    fn legacy_protocol_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/legacy-protocol-vectors.json"
        ))
        .expect("legacy protocol vectors must be valid JSON")
    }

    #[test]
    fn salted_formats_use_explicit_salt_and_expected_order() {
        #[derive(serde::Deserialize)]
        struct V {
            pass: String,
            salt: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        assert_eq!(
            salted_digest_hex("md5_pass_salt", &v.pass, &v.salt).unwrap(),
            digest_hex("md5", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap()
        );
        assert_eq!(
            salted_digest_hex("md5_salt_pass", &v.pass, &v.salt).unwrap(),
            digest_hex("md5", format!("{}{}", v.salt, v.pass).as_bytes()).unwrap()
        );
        assert_eq!(
            salted_digest_hex("sha1_pass_salt", &v.pass, &v.salt).unwrap(),
            digest_hex("sha1", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap()
        );
        assert_eq!(
            salted_digest_hex("sha256_salt_pass", &v.pass, &v.salt).unwrap(),
            digest_hex("sha256", format!("{}{}", v.salt, v.pass).as_bytes()).unwrap()
        );
        assert_eq!(
            salted_digest_hex("sha512_pass_salt", &v.pass, &v.salt).unwrap(),
            digest_hex("sha512", format!("{}{}", v.pass, v.salt).as_bytes()).unwrap()
        );
        assert!(salted_digest_hex("sha256", &v.pass, &v.salt).is_err());
    }

    #[test]
    fn salted_wordlist_search_finds_candidate_and_reports_attempts() {
        #[derive(serde::Deserialize)]
        struct V {
            candidates: Vec<String>,
            pass: String,
            salt: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        let target = salted_digest_hex("sha256_pass_salt", &v.pass, &v.salt).unwrap();
        let result =
            search_salted_wordlist("sha256_pass_salt", &target, &v.salt, &v.candidates).unwrap();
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
        struct V {
            candidate: String,
            md5_target: String,
            salt: String,
            invalid_target: String,
            empty_salt: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json")).unwrap();
        let words = vec![v.candidate];
        assert!(search_salted_wordlist("md5", &v.md5_target, &v.salt, &words).is_err());
        assert!(
            search_salted_wordlist("md5_pass_salt", &v.invalid_target, &v.salt, &words).is_err()
        );
        assert!(
            search_salted_wordlist("md5_pass_salt", &v.md5_target, &v.empty_salt, &words).is_err()
        );
    }

    #[test]
    fn salted_formats_are_normalized_and_report_base_digest_lengths() {
        assert_eq!(
            normalize_algorithm("MD5-PASS-SALT").unwrap(),
            "md5_pass_salt"
        );
        assert_eq!(
            normalize_algorithm("sha1_salt_pass").unwrap(),
            "sha1_salt_pass"
        );
        assert_eq!(expected_hex_len("md5_pass_salt").unwrap(), 32);
        assert_eq!(expected_hex_len("sha1_salt_pass").unwrap(), 40);
        assert_eq!(expected_hex_len("sha256_pass_salt").unwrap(), 64);
        assert_eq!(expected_hex_len("sha512_salt_pass").unwrap(), 128);
    }

    #[test]
    fn both_salted_placements_work_in_hashlist_and_bruteforce_search() {
        let vectors = legacy_protocol_vectors();
        let salt = vectors["salted"]["salt"].as_str().unwrap();
        let candidate = vectors["salted"]["candidate"].as_str().unwrap();
        let words = vec!["wrong".to_string(), candidate.to_string()];

        for algorithm in ["sha256_pass_salt", "sha256_salt_pass"] {
            let digest = salted_digest_hex(algorithm, candidate, salt).unwrap();
            let input = format!("{algorithm}:{salt}:{digest}");
            let targets = parse_hashlist(&input, None)
                .unwrap_or_else(|error| panic!("{algorithm} hashlist parse failed: {error}"));
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].target, format!("{salt}:{digest}"));

            let list_result = search_hashlist(&targets, &words)
                .unwrap_or_else(|error| panic!("{algorithm} hashlist search failed: {error}"));
            assert_eq!(list_result.matches.len(), 1, "{algorithm} hashlist match");
            assert_eq!(list_result.matches[0].candidate, candidate);

            let brute_result =
                search_bruteforce(algorithm, &format!("{salt}:{digest}"), candidate, 1, 2, 6)
                    .unwrap_or_else(|error| {
                        panic!("{algorithm} brute-force search failed: {error}")
                    });
            assert_eq!(
                brute_result.matches.len(),
                1,
                "{algorithm} brute-force match"
            );
            assert_eq!(brute_result.matches[0].candidate, candidate);
        }
    }

    #[test]
    fn all_eight_salted_vectors_cover_dictionary_hashlist_and_bruteforce_search() {
        #[derive(serde::Deserialize)]
        struct SaltedVector {
            algorithm: String,
            password: String,
            salt: String,
            digest: String,
        }
        #[derive(serde::Deserialize)]
        struct Fixture {
            salted: Vec<SaltedVector>,
        }

        let fixture: Fixture =
            serde_json::from_str(include_str!("../../test-vectors/hash-digests.json"))
                .expect("shared salted known-answer vectors must be valid JSON");
        assert_eq!(fixture.salted.len(), 8);

        for vector in fixture.salted {
            let candidates = vec!["wrong".to_string(), vector.password.clone()];
            let dictionary = search_salted_wordlist(
                &vector.algorithm,
                &vector.digest,
                &vector.salt,
                &candidates,
            )
            .unwrap_or_else(|error| {
                panic!("{} dictionary search failed: {error}", vector.algorithm)
            });
            assert_eq!(
                dictionary.matches.len(),
                1,
                "{} dictionary",
                vector.algorithm
            );
            assert_eq!(
                dictionary.matches[0].candidate, vector.password,
                "{} dictionary candidate",
                vector.algorithm
            );

            let hashlist_line = format!("{}:{}:{}", vector.algorithm, vector.salt, vector.digest);
            let targets = parse_hashlist(&hashlist_line, None).unwrap_or_else(|error| {
                panic!("{} hashlist parse failed: {error}", vector.algorithm)
            });
            let hashlist = search_hashlist(&targets, &candidates).unwrap_or_else(|error| {
                panic!("{} hashlist search failed: {error}", vector.algorithm)
            });
            assert_eq!(hashlist.matches.len(), 1, "{} hashlist", vector.algorithm);
            assert_eq!(
                hashlist.matches[0].candidate, vector.password,
                "{} hashlist candidate",
                vector.algorithm
            );

            // A one-symbol keyspace exercises prepend and append placement
            // without turning a format-coverage test into an expensive search.
            let brute_candidate = "d";
            let brute_digest =
                salted_digest_hex(&vector.algorithm, brute_candidate, &vector.salt).unwrap();
            let brute_target = format!("{}:{}", vector.salt, brute_digest);
            let brute =
                search_bruteforce(&vector.algorithm, &brute_target, brute_candidate, 1, 1, 1)
                    .unwrap_or_else(|error| {
                        panic!("{} brute-force failed: {error}", vector.algorithm)
                    });
            assert_eq!(brute.matches.len(), 1, "{} brute-force", vector.algorithm);
            assert_eq!(
                brute.matches[0].candidate, brute_candidate,
                "{} brute-force candidate",
                vector.algorithm
            );
        }
    }

    #[test]
    fn salted_hashlist_rejects_missing_or_malformed_salt_fields() {
        let digest = digest_hex("sha256", b"candidate").unwrap();
        assert!(parse_hashlist(&format!("sha256_pass_salt:{digest}"), None).is_err());
        assert!(parse_hashlist("sha256_pass_salt::not-a-digest", None).is_err());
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
        let vectors = legacy_protocol_vectors();
        let candidate = vectors["sha512_224"]["candidate"].as_str().unwrap();
        let wrong_candidate = vectors["sha512_224"]["wrong_candidate"].as_str().unwrap();
        let target = digest_hex("sha512_224", candidate.as_bytes())
            .unwrap()
            .to_ascii_uppercase();
        assert!(verify_candidate("SHA-512/224", candidate, &target).unwrap());
        assert!(!verify_candidate("SHA-512/224", wrong_candidate, &target).unwrap());
    }

    #[test]
    fn lm_known_vectors_and_partial_hash_verification_work() {
        #[derive(serde::Deserialize)]
        struct LmVectors {
            password: String,
            uppercase_password: String,
            password_hash: String,
            empty_password: String,
            empty_password_hash: String,
            partial_hash: String,
            uppercase_hash: String,
            wrong_candidate: String,
        }
        let vectors: LmVectors =
            serde_json::from_str(include_str!("../tests/fixtures/lm-vectors.json"))
                .expect("LM test vectors must be valid JSON");
        assert_eq!(
            compute_lm_hash(&vectors.password).unwrap(),
            vectors.password_hash
        );
        assert_eq!(
            compute_lm_hash(&vectors.uppercase_password).unwrap(),
            vectors.password_hash
        );
        assert_eq!(
            compute_lm_hash(&vectors.empty_password).unwrap(),
            vectors.empty_password_hash
        );
        assert!(verify_lm_candidate(&vectors.password, &vectors.partial_hash).unwrap());
        assert!(verify_lm_candidate(&vectors.password, &vectors.uppercase_hash).unwrap());
        assert!(!verify_lm_candidate(&vectors.wrong_candidate, &vectors.uppercase_hash).unwrap());
    }

    #[test]
    fn lm_dictionary_search_is_bounded_and_validates_targets() {
        #[derive(serde::Deserialize)]
        struct V {
            target: String,
            candidates: Vec<String>,
            invalid_targets: Vec<String>,
            oversized_candidate: String,
        }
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
        struct InvalidInput {
            password: String,
        }
        let vector: InvalidInput =
            serde_json::from_str(include_str!("../tests/fixtures/lm-invalid-input.json"))
                .expect("LM invalid-input fixture must be valid JSON");
        assert!(compute_lm_hash(&vector.password).is_err());
    }

    #[test]
    fn phpass_known_vector_and_bounded_dictionary_search_work() {
        #[derive(serde::Deserialize)]
        struct V {
            target: String,
            candidate: String,
            wrong_candidate: String,
            later_candidate: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/phpass-vectors.json")).unwrap();
        let delimiter = char::from(36);
        assert_eq!(validate_phpass_target(&v.target).unwrap(), 10);
        assert!(verify_phpass_candidate(&v.candidate, &v.target).unwrap());
        assert!(!verify_phpass_candidate(&v.wrong_candidate, &v.target).unwrap());
        let phpbb_target = format!("{delimiter}H{delimiter}{}", &v.target[3..]);
        assert!(verify_phpass_candidate(&v.candidate, &phpbb_target).unwrap());
        let words = vec![v.wrong_candidate, v.candidate.clone(), v.later_candidate];
        let result = search_phpass_wordlist(&v.target, &words).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.total_candidates, 3);
        assert_eq!(result.matches[0].candidate, v.candidate);
        assert_eq!(result.matches[0].candidate_index, 1);
        assert!(result.unmatched.is_empty());
    }

    #[test]
    fn phpass_rejects_malformed_targets_and_excessive_rounds() {
        #[derive(serde::Deserialize)]
        struct V {
            target: String,
            malformed_suffix: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/phpass-vectors.json")).unwrap();
        let delimiter = char::from(36);
        let too_many_rounds = format!("{delimiter}P{delimiter}C{}", &v.target[4..]);
        let malformed = [
            "not-a-phpass-hash".to_string(),
            format!("{delimiter}S{delimiter}{}", &v.target[3..]),
            too_many_rounds,
            format!("{delimiter}P{delimiter}8short{}", &v.target[12..]),
            format!("{delimiter}P{delimiter}8ohUJ.1sd{}", v.malformed_suffix),
        ];
        for value in malformed {
            assert!(validate_phpass_target(&value).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn phpass_search_rejects_candidate_budget_overrun() {
        #[derive(serde::Deserialize)]
        struct V {
            target: String,
            candidate: String,
        }
        let v: V =
            serde_json::from_str(include_str!("../tests/fixtures/phpass-vectors.json")).unwrap();
        let words = vec![v.candidate; MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_phpass_wordlist(&v.target, &words).is_err());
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
            assert!(
                validate_sha512crypt_target(&target).is_err(),
                "accepted {target}"
            );
        }

        let too_many_rounds =
            format!("{delimiter}6{delimiter}rounds=1000001{delimiter}salt{delimiter}{checksum}");
        assert!(validate_sha512crypt_target(&too_many_rounds).is_err());
        let too_few_rounds =
            format!("{delimiter}6{delimiter}rounds=999{delimiter}salt{delimiter}{checksum}");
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
        let words = vec![
            "wrong".to_string(),
            "hashcrypt-vector".to_string(),
            "later".to_string(),
        ];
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
    fn aliases_and_format_lengths_are_stable() {
        assert_eq!(normalize_algorithm("SHA-512/224").unwrap(), "sha512_224");
        assert_eq!(expected_hex_len("sha3-256").unwrap(), 64);
        assert!(normalize_algorithm("unknown").is_err());
    }

    #[test]
    fn every_adaptive_format_works_in_hashlist_and_bruteforce_search() {
        use sha_crypt::PasswordHasher;

        // Per-run candidate and salts keep test-only credential material out of source.
        // The candidate remains inside the tiny "ab" brute-force keyspace below.
        let candidate = random_bruteforce_candidate();
        let salt = random_test_token(8);
        let bcrypt_target = bcrypt::hash(candidate.as_str(), 4).unwrap();
        let md5crypt_digest = md5crypt_checksum(candidate.as_bytes(), salt.as_bytes());
        let md5crypt_target = "$1$".to_string() + &salt + "$" + &md5crypt_digest;
        let sha256crypt_target = ShaCrypt::SHA256
            .hash_password_with_salt(candidate.as_bytes(), salt.as_bytes())
            .unwrap()
            .to_string();
        let sha512crypt_target = ShaCrypt::SHA512
            .hash_password_with_salt(candidate.as_bytes(), salt.as_bytes())
            .unwrap()
            .to_string();

        let phpass_salt = random_test_token(8);
        let mut initial = Md5::new();
        initial.update(phpass_salt.as_bytes());
        initial.update(candidate.as_bytes());
        let mut phpass_digest = initial.finalize().to_vec();
        for _ in 0..(1u32 << 7) {
            let mut state = Md5::new();
            state.update(&phpass_digest);
            state.update(candidate.as_bytes());
            phpass_digest = state.finalize().to_vec();
        }
        let phpass_target = format!("$P$5{}{}", phpass_salt, encode_phpass64(&phpass_digest));
        let lm_target = compute_lm_hash(&candidate).unwrap();

        let cases = [
            ("bcrypt", bcrypt_target.clone()),
            ("md5crypt", md5crypt_target),
            ("sha256crypt", sha256crypt_target),
            ("sha512crypt", sha512crypt_target),
            ("phpass", phpass_target),
            ("lm", lm_target),
        ];
        let words = vec!["wrong".to_string(), candidate.clone()];
        for (algorithm, target) in cases {
            let targets = parse_hashlist(&format!("{algorithm}:{target}"), None)
                .unwrap_or_else(|error| panic!("{algorithm} hashlist parse failed: {error}"));
            let list_result = search_hashlist(&targets, &words)
                .unwrap_or_else(|error| panic!("{algorithm} hashlist search failed: {error}"));
            assert_eq!(list_result.matches.len(), 1, "{algorithm} hashlist match");
            assert_eq!(
                list_result.matches[0].candidate, candidate,
                "{algorithm} hashlist candidate"
            );

            let brute_result = search_bruteforce(algorithm, &target, "ab", 1, 2, 6)
                .unwrap_or_else(|error| panic!("{algorithm} brute-force search failed: {error}"));
            assert_eq!(
                brute_result.matches.len(),
                1,
                "{algorithm} brute-force match"
            );
            assert_eq!(
                brute_result.matches[0].candidate, candidate,
                "{algorithm} brute-force candidate"
            );
        }

        let oversized = vec!["candidate".to_string(); MAX_ADAPTIVE_CANDIDATES + 1];
        let adaptive_targets = parse_hashlist(&format!("bcrypt:{bcrypt_target}"), None).unwrap();
        assert!(search_hashlist(&adaptive_targets, &oversized).is_err());
        assert!(search_bruteforce("bcrypt", &bcrypt_target, "ab", 1, 7, 254).is_err());
    }

    #[test]
    fn encoded_formats_verify_candidates_and_support_bounded_search() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use digest::Digest;
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        use sha2::{Sha256, Sha512};

        type HmacSha1 = Hmac<Sha1>;
        let candidate = "HashCrypt-encoded-test";
        let salt = "Salt1234";

        let joomla_digest = digest_hex("md5", format!("{}{}", candidate, salt).as_bytes()).unwrap();
        let joomla_target = format!("{}:{}", joomla_digest, salt);
        assert!(encoded::verify_candidate("joomla_md5", candidate, &joomla_target).unwrap());

        let django_sha1_digest =
            digest_hex("sha1", format!("{}{}", salt, candidate).as_bytes()).unwrap();
        let django_sha1_target = "sha1$".to_string() + salt + "$" + &django_sha1_digest;
        assert!(encoded::verify_candidate("django_sha1", candidate, &django_sha1_target).unwrap());

        let mut django_pbkdf2_sha256 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(
            candidate.as_bytes(),
            salt.as_bytes(),
            1_000,
            &mut django_pbkdf2_sha256,
        );
        let django_pbkdf2_sha256_target =
            "pbkdf2_sha256$1000$".to_string() + salt + "$" + &STANDARD.encode(django_pbkdf2_sha256);
        assert!(encoded::verify_candidate(
            "django_pbkdf2_sha256",
            candidate,
            &django_pbkdf2_sha256_target,
        )
        .unwrap());

        let mut django_pbkdf2_sha1 = [0u8; 20];
        pbkdf2::pbkdf2_hmac::<Sha1>(
            candidate.as_bytes(),
            salt.as_bytes(),
            1_000,
            &mut django_pbkdf2_sha1,
        );
        let django_pbkdf2_sha1_target =
            "pbkdf2_sha1$1000$".to_string() + salt + "$" + &STANDARD.encode(django_pbkdf2_sha1);
        assert!(encoded::verify_candidate(
            "django_pbkdf2_sha1",
            candidate,
            &django_pbkdf2_sha1_target,
        )
        .unwrap());

        let mut drupal_input = Vec::new();
        drupal_input.extend_from_slice(b"salt1234");
        drupal_input.extend_from_slice(candidate.as_bytes());
        let mut drupal_digest = Sha512::digest(drupal_input).to_vec();
        for _ in 0..128 {
            let mut next = drupal_digest.clone();
            next.extend_from_slice(candidate.as_bytes());
            drupal_digest = Sha512::digest(next).to_vec();
        }
        let drupal_checksum = encoded::drupal7_crypt64(&drupal_digest);
        let drupal_target = format!("$S$5salt1234{}", &drupal_checksum[..43]);
        assert!(encoded::verify_candidate("drupal7", candidate, &drupal_target).unwrap());
        let drupal_known_target = "$S$5salt12341zDM9SJXzT3my1FDohdKj5WkfpDpl0yrQ96sinG0B3T";
        assert!(
            encoded::verify_candidate("drupal7", "hashcrypt-format-test", drupal_known_target,)
                .unwrap()
        );

        let aspnet_salt = b"HashCryptSalt123";
        let mut aspnet_subkey = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), aspnet_salt, 1_000, &mut aspnet_subkey);
        let mut aspnet_payload = vec![1u8];
        aspnet_payload.extend_from_slice(&1u32.to_be_bytes());
        aspnet_payload.extend_from_slice(&1_000u32.to_be_bytes());
        aspnet_payload.extend_from_slice(&(aspnet_salt.len() as u32).to_be_bytes());
        aspnet_payload.extend_from_slice(aspnet_salt);
        aspnet_payload.extend_from_slice(&aspnet_subkey);
        let aspnet_target = STANDARD.encode(aspnet_payload);
        assert!(
            encoded::verify_candidate("aspnet_identity_v3", candidate, &aspnet_target,).unwrap()
        );

        let netntlmv2_blob = concat!(
            "010100000000000000000000",
            "00000000",
            "aaaaaaaaaaaaaaaa",
            "00000000",
            "02000c00",
            "44006f006d00610069006e00",
            "01000c00",
            "530065007200760065007200",
            "00000000",
            "00000000",
        );
        let netntlmv2_target = format!(
            "User::Domain:0123456789abcdef:68cd0ab851e51c96aabc927bebef6a1c:{}",
            netntlmv2_blob,
        );
        assert!(encoded::verify_candidate("netntlmv2", "Password", &netntlmv2_target,).unwrap());

        let wpa_password = "hashcrypt-wifi-pass";
        let wpa_ssid = b"HashCrypt";
        let wpa_ap = hex::decode("001122334455").unwrap();
        let wpa_client = hex::decode("66778899aabb").unwrap();
        let mut wpa_pmk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(wpa_password.as_bytes(), wpa_ssid, 4_096, &mut wpa_pmk);
        let mut wpa_mac = <HmacSha1 as hmac::KeyInit>::new_from_slice(&wpa_pmk).unwrap();
        wpa_mac.update(b"PMK Name");
        wpa_mac.update(&wpa_ap);
        wpa_mac.update(&wpa_client);
        let wpa_pmkid = wpa_mac.finalize().into_bytes();
        let wpa_target = format!(
            "WPA*01*{}*{}*{}*{}***",
            hex::encode(&wpa_pmkid[..16]),
            hex::encode(&wpa_ap),
            hex::encode(&wpa_client),
            hex::encode(wpa_ssid),
        );
        assert!(encoded::verify_candidate("wpa_pmkid", wpa_password, &wpa_target).unwrap());

        let mixed = format!(
            "joomla_md5:{}\ndjango_sha1:{}\ndjango_pbkdf2_sha256:{}\ndjango_pbkdf2_sha1:{}\ndrupal7:{}\naspnet_identity_v3:{}\nnetntlmv2:{}\nwpa_pmkid:{}",
            joomla_target, django_sha1_target, django_pbkdf2_sha256_target,
            django_pbkdf2_sha1_target, drupal_target, aspnet_target,
            netntlmv2_target, wpa_target,
        );
        let targets = parse_hashlist(&mixed, None).unwrap();
        let words = vec![
            "not-the-password".to_string(),
            candidate.to_string(),
            "Password".to_string(),
            wpa_password.to_string(),
        ];
        let result = search_hashlist(&targets, &words).unwrap();
        assert_eq!(result.matches.len(), 8);

        let brute_digest = digest_hex("md5", b"absalt").unwrap();
        let brute_target = format!("{}:salt", brute_digest);
        let brute = search_bruteforce("joomla_md5", &brute_target, "ab", 1, 2, 6).unwrap();
        assert_eq!(brute.matches.len(), 1);
        assert_eq!(brute.matches[0].candidate, "ab");
    }

    #[test]
    fn netntlmv1_supports_standard_ess_and_bounded_bruteforce() {
        let vectors = legacy_protocol_vectors();
        let standard = vectors["netntlmv1"]["standard"].as_str().unwrap();
        let ess = vectors["netntlmv1"]["ess"].as_str().unwrap();
        let password = vectors["netntlmv1"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["netntlmv1"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(normalize_algorithm("NetNTLMv1").unwrap(), "netntlmv1");
        assert!(validate_encoded_target("netntlmv1", standard).is_ok());
        assert!(verify_candidate("netntlmv1", password, standard).unwrap());
        assert!(verify_candidate("netntlmv1", password, ess).unwrap());
        assert!(!verify_candidate("netntlmv1", wrong_candidate, standard).unwrap());

        for malformed in [
            "not-a-netntlmv1-capture",
            "user:domain:0123456789abcdef:000000000000000000000000000000000000000000000000",
            "user::domain:invalid:000000000000000000000000000000000000000000000000",
            "user::domain:0123456789abcdef:short",
        ] {
            assert!(
                validate_encoded_target("netntlmv1", malformed).is_err(),
                "malformed NetNTLMv1 target unexpectedly validated: {malformed}"
            );
        }

        let challenge = hex::decode("0123456789abcdef").unwrap();
        let nt_hash = hex::decode(&digest_hex("ntlm", b"a").unwrap()).unwrap();
        let response = legacy_hash_compat::netntlmv1_response(&nt_hash, &challenge).unwrap();
        let target = format!("user::domain:0123456789abcdef:{}", hex::encode(response),);
        let result = search_bruteforce("netntlmv1", &target, "ab", 1, 1, 2).unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].candidate, "a");
        assert_eq!(result.matches[0].candidate_index, 0);
    }

    #[test]
    fn scrypt_phc_validation_and_bounded_search_work() {
        let vectors = legacy_protocol_vectors();
        let target = vectors["scrypt"]["target"].as_str().unwrap();
        let password = vectors["scrypt"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["scrypt"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(normalize_algorithm("scrypt").unwrap(), "scrypt");
        assert!(validate_encoded_target("scrypt", target).is_ok());
        assert!(verify_candidate("scrypt", password, target).unwrap());
        assert!(!verify_candidate("scrypt", wrong_candidate, target).unwrap());
        assert!(!verify_candidate("scrypt", &"x".repeat(513), target).unwrap());

        let over_log_n = target.replace("ln=10", "ln=17");
        let over_r = target.replace("r=1", "r=9");
        let over_p = target.replace("p=1", "p=3");
        for malformed in [
            "not-a-scrypt-phc-target",
            over_log_n.as_str(),
            over_r.as_str(),
            over_p.as_str(),
        ] {
            assert!(
                validate_encoded_target("scrypt", malformed).is_err(),
                "unsafe or malformed scrypt target unexpectedly validated: {malformed}"
            );
        }

        let targets = parse_hashlist(&format!("scrypt:{target}"), None).unwrap();
        let words = vec!["wrong".to_string(), password.to_string()];
        let list = search_hashlist(&targets, &words).unwrap();
        assert_eq!(list.matches.len(), 1);
        assert_eq!(list.matches[0].candidate, password);

        let brute_target = vectors["scrypt"]["brute_target"].as_str().unwrap();
        let brute = search_bruteforce("scrypt", brute_target, "ab", 1, 1, 2).unwrap();
        assert_eq!(brute.matches.len(), 1);
        assert_eq!(brute.matches[0].candidate, "a");
    }

    #[test]
    fn argon2_variants_validate_and_support_bounded_search() {
        let vectors = legacy_protocol_vectors();
        let password = vectors["argon2"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["argon2"]["wrong_candidate"].as_str().unwrap();
        let targets: Vec<String> =
            serde_json::from_value(vectors["argon2"]["targets"].clone()).unwrap();
        assert_eq!(normalize_algorithm("argon2id").unwrap(), "argon2");
        assert_eq!(normalize_algorithm("argon2i").unwrap(), "argon2");
        assert_eq!(normalize_algorithm("argon2d").unwrap(), "argon2");
        for target in &targets {
            assert!(validate_encoded_target("argon2", target).is_ok());
            assert!(verify_candidate("argon2", password, target).unwrap());
            assert!(!verify_candidate("argon2", wrong_candidate, target).unwrap());
            assert!(!verify_candidate("argon2", &"x".repeat(513), target).unwrap());
        }

        let excessive_t = targets[0].replace("t=2", "t=4");
        let excessive_m = targets[0].replace("m=32", "m=65537");
        let excessive_p = targets[0].replace("p=1", "p=5");
        let unsupported_version = targets[0].replace("v=19", "v=20");
        let unsupported_variant = targets[0].replace("argon2id", "argon2x");
        for malformed in [
            "not-an-argon2-phc-target",
            excessive_t.as_str(),
            excessive_m.as_str(),
            excessive_p.as_str(),
            unsupported_version.as_str(),
            unsupported_variant.as_str(),
        ] {
            assert!(
                validate_encoded_target("argon2", malformed).is_err(),
                "unsafe or malformed Argon2 target unexpectedly validated: {malformed}"
            );
        }

        let lines = targets
            .iter()
            .map(|target| format!("argon2:{target}"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = parse_hashlist(&lines, None).unwrap();
        let candidates = vec!["wrong".to_string(), password.to_string()];
        let list = search_hashlist(&parsed, &candidates).unwrap();
        assert_eq!(list.matches.len(), 3);

        let brute_target = vectors["argon2"]["brute_target"].as_str().unwrap();
        let brute = search_bruteforce("argon2", brute_target, "ab", 1, 1, 2).unwrap();
        assert_eq!(brute.matches.len(), 1);
        assert_eq!(brute.matches[0].candidate, "a");
    }

    #[test]
    fn wpa_eapol_known_answer_validation_and_bounded_search_work() {
        let vectors = legacy_protocol_vectors();
        let target = vectors["wpa_eapol"]["target"].as_str().unwrap();
        let password = vectors["wpa_eapol"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["wpa_eapol"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(normalize_algorithm("wpa-eapol-22000").unwrap(), "wpa_eapol");
        assert!(validate_encoded_target("wpa_eapol", target).is_ok());
        assert!(verify_candidate("wpa_eapol", password, target).unwrap());
        assert!(!verify_candidate("wpa_eapol", wrong_candidate, target).unwrap());
        assert!(!verify_candidate("wpa_eapol", &"x".repeat(513), target).unwrap());

        let wrong_pair = target.strip_suffix("*00").unwrap().to_string() + "*01";
        let wrong_mode = target.replacen("WPA*02*", "WPA*01*", 1);
        for malformed in [
            "not-a-WPA-EAPOL-record",
            wrong_pair.as_str(),
            wrong_mode.as_str(),
        ] {
            assert!(
                validate_encoded_target("wpa_eapol", malformed).is_err(),
                "malformed WPA EAPOL target unexpectedly validated: {malformed}"
            );
        }

        let parsed = parse_hashlist(&format!("wpa_eapol:{target}"), None).unwrap();
        let candidates = vec!["wrong".to_string(), password.to_string()];
        let list = search_hashlist(&parsed, &candidates).unwrap();
        assert_eq!(list.matches.len(), 1);
        assert_eq!(list.matches[0].candidate, password);

        let brute = search_bruteforce("wpa_eapol", target, "a", 8, 8, 1).unwrap();
        assert_eq!(brute.matches.len(), 1);
        assert_eq!(brute.matches[0].candidate, password);
    }

    #[test]
    fn shared_encoded_vectors_verify_in_hashlist_and_bruteforce_search() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/hash-digests.json"))
                .expect("shared encoded vectors must be valid JSON");
        let vectors = fixture["encoded"]
            .as_array()
            .expect("encoded vectors array");
        assert_eq!(vectors.len(), 20);

        let mut lines = Vec::new();
        let wrong_candidate = legacy_protocol_vectors()["wrong_candidate"]
            .as_str()
            .unwrap()
            .to_string();
        let mut candidates = vec![wrong_candidate.clone()];
        for vector in vectors {
            let algorithm = vector["algorithm"].as_str().unwrap();
            let candidate = vector["password"].as_str().unwrap();
            let target = vector["target"].as_str().unwrap();
            validate_encoded_target(algorithm, target).unwrap();
            assert!(
                verify_candidate(algorithm, candidate, target).unwrap(),
                "known-answer candidate failed for {algorithm}"
            );
            assert!(
                !verify_candidate(algorithm, &wrong_candidate, target).unwrap(),
                "negative candidate unexpectedly matched for {algorithm}"
            );
            lines.push(format!("{algorithm}:{target}"));
            if !candidates.iter().any(|existing| existing == candidate) {
                candidates.push(candidate.to_string());
            }
        }

        let parsed = parse_hashlist(&lines.join("\n"), None).unwrap();
        assert_eq!(parsed.len(), vectors.len());
        let result = search_hashlist(&parsed, &candidates).unwrap();
        assert_eq!(result.matches.len(), vectors.len());
        assert!(result.unmatched.is_empty());

        let brute_target =
            "$pbkdf2-sha256$1000$c2FsdDEyMzQ$tVddRfcOwEjsuYWuyTEC7YxEh82FYiGKDSKAGf1oy84";
        let brute = search_bruteforce("pbkdf2_sha256", brute_target, "ab", 1, 1, 2).unwrap();
        assert_eq!(brute.matches.len(), 1);
        assert_eq!(brute.matches[0].candidate, "a");
        assert!(search_bruteforce("pbkdf2_sha256", brute_target, "ab", 1, 7, 254,).is_err());
    }

    #[test]
    fn pbkdf2_mcf_rejects_malformed_and_excessive_targets() {
        assert_eq!(
            normalize_algorithm("pbkdf2-hmac-sha1").unwrap(),
            "pbkdf2_sha1"
        );
        assert_eq!(
            normalize_algorithm("pbkdf2-sha256").unwrap(),
            "pbkdf2_sha256"
        );
        let malformed = [
            "$pbkdf2-sha256$0$c2FsdDEyMzQ$GtEehg/HYcOhgyfQAaRCNbcpvAvZKi0ukk4oC56jWcM",
            "$pbkdf2-sha256$1000001$c2FsdDEyMzQ$GtEehg/HYcOhgyfQAaRCNbcpvAvZKi0ukk4oC56jWcM",
            "$pbkdf2-sha256$01000$c2FsdDEyMzQ$GtEehg/HYcOhgyfQAaRCNbcpvAvZKi0ukk4oC56jWcM",
            "$pbkdf2-sha256$1000$not*base64$GtEehg/HYcOhgyfQAaRCNbcpvAvZKi0ukk4oC56jWcM",
            "$pbkdf2-sha256$1000$c2FsdDEyMzQ$short",
        ];
        for target in malformed {
            assert!(
                validate_encoded_target("pbkdf2_sha256", target).is_err(),
                "malformed PBKDF2 target unexpectedly validated: {target}"
            );
        }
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
    fn mixed_hashlist_parser_normalizes_lines_aliases_and_rejects_malformed_rows() {
        let md5 = digest_hex("md5", b"alpha").unwrap();
        let sha = digest_hex("sha256", b"beta").unwrap();

        // CRLF, surrounding whitespace, comments, canonical aliases, and
        // case-insensitive raw hex should produce a stable ordered list.
        let input = format!(
            "  # imported targets\r\n\r\n MD5 : {} \r\n SHA-256 : {} \r\n sha256:{} \r\n",
            md5.to_ascii_uppercase(),
            sha.to_ascii_uppercase(),
            sha
        );
        let targets = parse_hashlist(&input, None).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].algorithm, "md5");
        assert_eq!(targets[0].target, md5);
        assert_eq!(targets[1].algorithm, "sha256");
        assert_eq!(targets[1].target, sha);

        // A selected default algorithm also accepts unprefixed raw digests.
        let unprefixed = parse_hashlist(
            &format!("  {}  \r\n", sha.to_ascii_uppercase()),
            Some("SHA-256"),
        )
        .unwrap();
        assert_eq!(unprefixed.len(), 1);
        assert_eq!(unprefixed[0].algorithm, "sha256");
        assert_eq!(unprefixed[0].target, sha);

        let malformed = [
            ("missing algorithm prefix", format!("# header\n\n{sha}")),
            ("unknown algorithm", "not-a-real-algorithm:abcd".to_string()),
            ("empty digest", "sha256:".to_string()),
            ("non-hex digest", "sha256:not-a-hex-digest".to_string()),
            ("missing salted digest", "sha256_salt_pass:salt".to_string()),
            ("empty salted salt", format!("sha256_salt_pass::{sha}")),
            (
                "invalid salted digest",
                "sha256_salt_pass:salt:bad".to_string(),
            ),
            (
                "malformed encoded target",
                "pbkdf2_sha256:not-a-phc-target".to_string(),
            ),
        ];
        for (label, value) in malformed {
            assert!(
                parse_hashlist(&value, None).is_err(),
                "accepted {label}: {value}"
            );
        }

        let comments_only = parse_hashlist("# comment\r\n  # another comment\r\n", None);
        assert!(comments_only.is_err());
    }

    #[test]
    fn mixed_hashlist_parser_enforces_unique_target_limit() {
        let make_input = |count: usize| {
            (0..count)
                .map(|index| format!("sha256:{index:064x}"))
                .collect::<Vec<_>>()
                .join("\n")
        };

        let at_limit = parse_hashlist(&make_input(100_000), None).unwrap();
        assert_eq!(at_limit.len(), 100_000);

        let over_limit = make_input(100_001);
        let error = parse_hashlist(&over_limit, None).unwrap_err();
        assert!(error.to_string().contains("100,000-target limit"));

        // Repeated rows do not consume additional unique-target capacity.
        let lowercase = format!("sha256:{}", "a".repeat(64));
        let uppercase_alias = format!("SHA-256:{}", "A".repeat(64));
        let duplicates = format!("{lowercase}\n{uppercase_alias}");
        let parsed = parse_hashlist(&duplicates, None).unwrap();
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn md5crypt_known_answer_validation_and_bounded_search_work() {
        let vectors = legacy_protocol_vectors();
        let target = vectors["md5crypt"]["target"].as_str().unwrap();
        let password = vectors["md5crypt"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["md5crypt"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(normalize_algorithm("MD5-crypt").unwrap(), "md5crypt");
        validate_md5crypt_target(target).unwrap();
        assert!(verify_md5crypt_candidate(password, target).unwrap());
        assert!(!verify_md5crypt_candidate(wrong_candidate, target).unwrap());
        assert!(!verify_md5crypt_candidate(&"x".repeat(513), target).unwrap());

        let words = vec![
            wrong_candidate.to_string(),
            password.to_string(),
            "later".to_string(),
        ];
        let result = search_md5crypt_wordlist(target, &words).unwrap();
        assert_eq!(result.attempts, 2);
        assert_eq!(result.matches[0].candidate, password);
        assert_eq!(result.matches[0].candidate_index, 1);

        let parsed = parse_hashlist(&format!("md5crypt:{target}"), None).unwrap();
        let mixed = search_hashlist(&parsed, &words).unwrap();
        assert_eq!(mixed.matches[0].candidate, password);

        for malformed in [
            "$6$salt$qJH7.N4xYta3aEG/dfqo/0",
            "$1$toolongsalt$qJH7.N4xYta3aEG/dfqo/0",
            "$1$salt$short",
            "$1$bad*salt$qJH7.N4xYta3aEG/dfqo/0",
            "$1$salt$qJH7.N4xYta3aEG/dfqo/00",
        ] {
            assert!(
                validate_md5crypt_target(malformed).is_err(),
                "malformed MD5-crypt target unexpectedly validated: {malformed}"
            );
        }
        let oversized = vec![password.to_string(); MAX_ADAPTIVE_CANDIDATES + 1];
        assert!(search_md5crypt_wordlist(target, &oversized).is_err());
    }

    #[test]
    fn sha256crypt_validates_bounds_and_supports_mixed_hashlist() {
        let vectors = legacy_protocol_vectors();
        let target = vectors["sha256crypt"]["target"].as_str().unwrap();
        let password = vectors["sha256crypt"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["sha256crypt"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(normalize_algorithm("SHA-256-crypt").unwrap(), "sha256crypt");
        assert_eq!(validate_sha256crypt_target(target).unwrap(), 5_000);
        assert!(verify_candidate("sha256crypt", password, target).unwrap());
        assert!(!verify_candidate("sha256crypt", wrong_candidate, target).unwrap());
        assert!(!verify_candidate("sha256crypt", &"x".repeat(513), target).unwrap());

        let parsed = parse_hashlist(&format!("sha256crypt:{target}"), None).unwrap();
        let words = vec![wrong_candidate.to_string(), password.to_string()];
        let result = search_hashlist(&parsed, &words).unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].candidate, password);
        assert_eq!(result.matches[0].candidate_index, 1);

        for malformed in [
            "$5$rounds=999$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            "$5$rounds=1000001$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            "$5$saltstring$short",
            "$6$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            "$5$bad*salt$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
        ] {
            assert!(
                validate_sha256crypt_target(malformed).is_err(),
                "malformed SHA-256crypt target unexpectedly validated: {malformed}"
            );
        }
    }

    #[test]
    fn kerberos_etype23_known_answers_and_hashlist_search() {
        let vectors = legacy_protocol_vectors();
        let tgs = vectors["kerberos"]["tgs"].as_str().unwrap();
        let asrep = vectors["kerberos"]["asrep"].as_str().unwrap();
        let password = vectors["kerberos"]["password"].as_str().unwrap();
        let wrong_candidate = vectors["kerberos"]["wrong_candidate"].as_str().unwrap();
        assert_eq!(
            normalize_algorithm("Kerberos 5 TGS-REP").unwrap(),
            "krb5tgs"
        );
        assert_eq!(
            normalize_algorithm("Kerberos 5 AS-REP").unwrap(),
            "krb5asrep"
        );
        validate_encoded_target("krb5tgs", tgs).unwrap();
        validate_encoded_target("krb5asrep", asrep).unwrap();
        assert!(verify_candidate("krb5tgs", password, tgs).unwrap());
        assert!(verify_candidate("krb5asrep", password, asrep).unwrap());
        assert!(!verify_candidate("krb5tgs", wrong_candidate, tgs).unwrap());
        assert!(!verify_candidate("krb5asrep", wrong_candidate, asrep).unwrap());
        assert!(!verify_candidate("krb5tgs", &"x".repeat(513), tgs).unwrap());

        let targets = parse_hashlist(&format!("krb5tgs:{tgs}\nkrb5asrep:{asrep}"), None).unwrap();
        let words = vec![wrong_candidate.to_string(), password.to_string()];
        let result = search_hashlist(&targets, &words).unwrap();
        assert_eq!(result.matches.len(), 2);
        assert!(result.unmatched.is_empty());
        assert!(validate_encoded_target("krb5tgs", &tgs.replace("$23$", "$18$")).is_err());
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
        assert_eq!(
            salted.len(),
            8,
            "all explicit salt-order variants must be covered"
        );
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

        let adaptive = fixture["adaptive"]
            .as_array()
            .expect("adaptive vectors array");
        assert_eq!(
            adaptive.len(),
            6,
            "LM, PHPass, bcrypt, MD5-crypt, SHA-256crypt, and SHA-512crypt vectors must be covered"
        );
        for vector in adaptive {
            let algorithm = vector["algorithm"].as_str().expect("algorithm");
            let password = vector["password"].as_str().expect("password");
            let target = vector["target"].as_str().expect("target");
            let verified = match algorithm {
                "lm" => verify_lm_candidate(password, target).unwrap(),
                "phpass" => verify_phpass_candidate(password, target).unwrap(),
                "bcrypt" => verify_bcrypt_candidate(password, target).unwrap(),
                "md5crypt" => verify_md5crypt_candidate(password, target).unwrap(),
                "sha256crypt" => verify_sha256crypt_candidate(password, target).unwrap(),
                "sha512crypt" => verify_sha512crypt_candidate(password, target).unwrap(),
                other => panic!("unexpected shared adaptive vector: {other}"),
            };
            assert!(
                verified,
                "adaptive known-answer vector failed for {algorithm}"
            );
        }

        let encoded = fixture["encoded"]
            .as_array()
            .expect("encoded MCF vectors array");
        assert_eq!(
            encoded.len(),
            20,
            "all shared Rust encoded candidate-search vectors must be covered"
        );
        for vector in encoded {
            let algorithm = vector["algorithm"].as_str().expect("algorithm");
            let password = vector["password"].as_str().expect("password");
            let target = vector["target"].as_str().expect("target");
            assert!(
                verify_candidate(algorithm, password, target).unwrap(),
                "encoded candidate-search parity vector failed for {algorithm}"
            );
        }
    }
}
