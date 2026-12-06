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
use std::collections::{HashMap, HashSet};
use std::time::Instant;

pub mod crypto;

pub const FORMATS: &[&str] = &[
    "md4", "md5", "ntlm", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha512_224", "sha512_256", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "ripemd160", "blake2b", "blake2s",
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
        "md4" | "md5" | "ntlm" => 32,
        "sha1" | "ripemd160" => 40,
        "sha224" | "sha512_224" | "sha3_224" => 56,
        "sha256" | "sha512_256" | "sha3_256" | "blake2s" => 64,
        "sha384" | "sha3_384" => 96,
        "sha512" | "sha3_512" | "blake2b" => 128,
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
}
