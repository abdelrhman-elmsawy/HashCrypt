use base64::{engine::general_purpose::STANDARD, Engine};
use digest::Digest;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use anyhow::{anyhow, Result};

const DRUPAL7_ITOA64: &[u8] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn all_hex(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 || !all_hex(value) {
        return Err(anyhow!("invalid hexadecimal field"));
    }
    Ok(hex::decode(value)?)
}

fn decode_base64(value: &str) -> Result<Vec<u8>> {
    let mut padded = value.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    Ok(STANDARD.decode(padded)?)
}

fn decode_ab64(value: &str) -> Result<Vec<u8>> {
    if value.len() > 1_366
        || value.len() % 4 == 1
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/')
        })
    {
        return Err(anyhow!("invalid adapted base64 field"));
    }
    let mut standard = value.replace('.', "+");
    match standard.len() % 4 {
        0 => {}
        2 => standard.push_str("=="),
        3 => standard.push('='),
        _ => return Err(anyhow!("invalid adapted base64 length")),
    }
    Ok(STANDARD.decode(standard)?)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn drupal7_parameters(target: &str) -> Result<(u32, &str, &str)> {
    if target.len() != 55 || !target.is_ascii() || !target.starts_with("$S$") {
        return Err(anyhow!("invalid Drupal 7 target"));
    }
    let count_log2 = DRUPAL7_ITOA64.iter()
        .position(|byte| *byte as char == target.as_bytes()[3] as char)
        .ok_or_else(|| anyhow!("invalid Drupal 7 iteration character"))? as u32;
    if !(7..=16).contains(&count_log2) {
        return Err(anyhow!("Drupal 7 work factor exceeds the supported bound"));
    }
    let salt = &target[4..12];
    let checksum = &target[12..];
    if salt.len() != 8 || checksum.len() != 43
        || !salt.bytes().chain(checksum.bytes()).all(|byte| DRUPAL7_ITOA64.contains(&byte)) {
        return Err(anyhow!("invalid Drupal 7 salt or checksum"));
    }
    Ok((count_log2, salt, checksum))
}

pub(crate) fn drupal7_crypt64(data: &[u8]) -> String {
    let mut output = String::new();
    let mut index = 0usize;
    while index < data.len() {
        let mut value = data[index] as u32;
        index += 1;
        output.push(DRUPAL7_ITOA64[(value & 0x3f) as usize] as char);
        if index < data.len() {
            value |= (data[index] as u32) << 8;
        }
        output.push(DRUPAL7_ITOA64[((value >> 6) & 0x3f) as usize] as char);
        if index >= data.len() {
            break;
        }
        index += 1;
        if index < data.len() {
            value |= (data[index] as u32) << 16;
        }
        output.push(DRUPAL7_ITOA64[((value >> 12) & 0x3f) as usize] as char);
        if index >= data.len() {
            break;
        }
        index += 1;
        output.push(DRUPAL7_ITOA64[((value >> 18) & 0x3f) as usize] as char);
    }
    output
}

fn validate_django_pbkdf2(target: &str, prefix: &str, digest_len: usize) -> Result<()> {
    let parts: Vec<&str> = target.split('
pub(crate) fn validate_target(algorithm: &str, target: &str) -> Result<()> {
    match algorithm {
        "joomla_md5" => {
            let (digest, salt) = target.split_once(':')
                .ok_or_else(|| anyhow!("Joomla target must use digest:salt syntax"))?;
            if digest.len() != 32 || !all_hex(digest) || salt.is_empty()
                || salt.len() > 64 || salt.chars().any(|ch| matches!(ch, ':' | '\r' | '\n')) {
                return Err(anyhow!("invalid Joomla salted-MD5 target"));
            }
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            if parts.len() != 3 || parts[0] != "sha1" || parts[1].is_empty()
                || parts[1].len() > 256 || parts[2].len() != 40 || !all_hex(parts[2]) {
                return Err(anyhow!("invalid Django SHA-1 target"));
            }
        }
        "django_pbkdf2_sha256" => validate_django_pbkdf2(target, "pbkdf2_sha256", 32)?,
        "django_pbkdf2_sha1" => validate_django_pbkdf2(target, "pbkdf2_sha1", 20)?,
        "pbkdf2_sha1" | "pbkdf2_sha256" | "pbkdf2_sha512" => {
            pbkdf2_mcf_parameters(algorithm, target)?;
        }
        "drupal7" => { drupal7_parameters(target)?; }
        "aspnet_identity_v3" => {
            if target.is_empty() || target.len() > 256 {
                return Err(anyhow!("invalid ASP.NET Identity V3 target length"));
            }
            let payload = decode_base64(target)?;
            if payload.len() < 45 || payload[0] != 1 {
                return Err(anyhow!("invalid ASP.NET Identity V3 payload"));
            }
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            if prf > 2 || !(1..=1_000_000).contains(&rounds)
                || !(16..=64).contains(&salt_len) {
                return Err(anyhow!("ASP.NET Identity V3 parameters exceed supported bounds"));
            }
            let subkey_len = payload.len().saturating_sub(13 + salt_len);
            if !(16..=64).contains(&subkey_len) {
                return Err(anyhow!("invalid ASP.NET Identity V3 subkey length"));
            }
        }
        "netntlmv2" => {
            if target.len() > 16_384 {
                return Err(anyhow!("NetNTLMv2 target exceeds the input limit"));
            }
            let parts: Vec<&str> = target.split(':').collect();
            if parts.len() != 6 || !parts[1].is_empty()
                || parts[0].is_empty() || parts[0].len() > 256
                || parts[2].len() > 256 || parts[3].len() != 16
                || parts[4].len() != 32 || parts[5].len() < 64
                || parts[5].len() > 8192 || parts[5].len() % 2 != 0
                || !parts[5].to_ascii_lowercase().starts_with("01010000") {
                return Err(anyhow!("invalid NetNTLMv2 capture structure"));
            }
            for field in [parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid NetNTLMv2 hexadecimal field"));
                }
            }
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            if parts.len() != 9 || parts[0] != "WPA" || parts[1] != "01"
                || !parts[6].is_empty() || !parts[7].is_empty() || !parts[8].is_empty()
                || parts[2].len() != 32 || parts[3].len() != 12 || parts[4].len() != 12
                || !(2..=64).contains(&parts[5].len()) || parts[5].len() % 2 != 0 {
                return Err(anyhow!("invalid WPA PMKID 22000 record"));
            }
            for field in [parts[2], parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid WPA PMKID hexadecimal field"));
                }
            }
        }
        _ => return Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
    Ok(())
}

pub(crate) fn verify_candidate(algorithm: &str, candidate: &str, target: &str) -> Result<bool> {
    validate_target(algorithm, target)?;
    match algorithm {
        "joomla_md5" => {
            let (expected, salt) = target.split_once(':').unwrap();
            let mut input = Vec::with_capacity(candidate.len() + salt.len());
            input.extend_from_slice(candidate.as_bytes());
            input.extend_from_slice(salt.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("md5", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(expected)?))
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            let mut input = Vec::with_capacity(parts[1].len() + candidate.len());
            input.extend_from_slice(parts[1].as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("sha1", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(parts[2])?))
        }
        "django_pbkdf2_sha256" | "django_pbkdf2_sha1" => {
            let parts: Vec<&str> = target.split('        "drupal7" => {
            let (count_log2, salt, _) = drupal7_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut input = Vec::with_capacity(salt.len() + candidate.len());
            input.extend_from_slice(salt.as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let mut digest = Sha512::digest(input).to_vec();
            for _ in 0..(1u32 << count_log2) {
                let mut next = Vec::with_capacity(digest.len() + candidate.len());
                next.extend_from_slice(&digest);
                next.extend_from_slice(candidate.as_bytes());
                digest = Sha512::digest(next).to_vec();
            }
            let checksum = drupal7_crypt64(&digest);
            let rendered = format!("{}{}", &target[..12], &checksum[..43]);
            Ok(constant_time_eq(rendered.as_bytes(), target.as_bytes()))
        }
        "aspnet_identity_v3" => {
            let payload = decode_base64(target)?;
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            let salt = &payload[13..13 + salt_len];
            let expected = &payload[13 + salt_len..];
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            match prf {
                0 => pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual),
                1 => pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual),
                2 => pbkdf2::pbkdf2_hmac::<Sha512>(candidate.as_bytes(), salt, rounds, &mut actual),
                _ => return Ok(false),
            }
            Ok(constant_time_eq(&actual, expected))
        }
        "netntlmv2" => {
            let parts: Vec<&str> = target.split(':').collect();
            let username = parts[0];
            let domain = parts[2];
            let challenge = decode_hex(parts[3])?;
            let expected = decode_hex(parts[4])?;
            let blob = decode_hex(parts[5])?;
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let identity = format!("{}{}", username.to_uppercase(), domain);
            let identity_utf16: Vec<u8> = identity.encode_utf16()
                .flat_map(u16::to_le_bytes).collect();
            let response_key = crate::legacy_hash_compat::hmac_md5(&nt_hash, &identity_utf16)?;
            let mut proof_input = challenge;
            proof_input.extend_from_slice(&blob);
            let actual = crate::legacy_hash_compat::hmac_md5(&response_key, &proof_input)?;
            Ok(constant_time_eq(&actual, &expected))
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            let expected = decode_hex(parts[2])?;
            let ap_mac = decode_hex(parts[3])?;
            let client_mac = decode_hex(parts[4])?;
            let ssid = decode_hex(parts[5])?;
            let mut pmk = [0u8; 32];
            if candidate.len() == 64 && all_hex(candidate) {
                pmk.copy_from_slice(&decode_hex(candidate)?);
            } else {
                let password = candidate.as_bytes();
                if !(8..=63).contains(&password.len()) {
                    return Ok(false);
                }
                pbkdf2::pbkdf2_hmac::<Sha1>(password, &ssid, 4096, &mut pmk);
            }
            let mut pmkid_input = b"PMK Name".to_vec();
            pmkid_input.extend_from_slice(&ap_mac);
            pmkid_input.extend_from_slice(&client_mac);
            let actual = crate::legacy_hash_compat::hmac_sha1(&pmk, &pmkid_input)?;
            Ok(constant_time_eq(&actual[..16], &expected))
        }
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }).collect();
            let rounds: u32 = parts[1].parse()?;
            let salt = parts[2].as_bytes();
            let expected = decode_base64(parts[3])?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            if algorithm == "django_pbkdf2_sha256" {
                pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual);
            } else {
                pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual);
            }
            Ok(constant_time_eq(&actual, &expected))
        }
        "pbkdf2_sha1" | "pbkdf2_sha256" | "pbkdf2_sha512" => {
            let (rounds, salt, expected) = pbkdf2_mcf_parameters(algorithm, target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            match algorithm {
                "pbkdf2_sha1" => pbkdf2::pbkdf2_hmac::<Sha1>(
                    candidate.as_bytes(), &salt, rounds, &mut actual,
                ),
                "pbkdf2_sha256" => pbkdf2::pbkdf2_hmac::<Sha256>(
                    candidate.as_bytes(), &salt, rounds, &mut actual,
                ),
                "pbkdf2_sha512" => pbkdf2::pbkdf2_hmac::<Sha512>(
                    candidate.as_bytes(), &salt, rounds, &mut actual,
                ),
                _ => unreachable!(),
            }
            Ok(constant_time_eq(&actual, &expected))
        }
        "drupal7" => {
            let (count_log2, salt, _) = drupal7_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut input = Vec::with_capacity(salt.len() + candidate.len());
            input.extend_from_slice(salt.as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let mut digest = Sha512::digest(input).to_vec();
            for _ in 0..(1u32 << count_log2) {
                let mut next = Vec::with_capacity(digest.len() + candidate.len());
                next.extend_from_slice(&digest);
                next.extend_from_slice(candidate.as_bytes());
                digest = Sha512::digest(next).to_vec();
            }
            let checksum = drupal7_crypt64(&digest);
            let rendered = format!("{}{}", &target[..12], &checksum[..43]);
            Ok(constant_time_eq(rendered.as_bytes(), target.as_bytes()))
        }
        "aspnet_identity_v3" => {
            let payload = decode_base64(target)?;
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            let salt = &payload[13..13 + salt_len];
            let expected = &payload[13 + salt_len..];
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            match prf {
                0 => pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual),
                1 => pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual),
                2 => pbkdf2::pbkdf2_hmac::<Sha512>(candidate.as_bytes(), salt, rounds, &mut actual),
                _ => return Ok(false),
            }
            Ok(constant_time_eq(&actual, expected))
        }
        "netntlmv2" => {
            let parts: Vec<&str> = target.split(':').collect();
            let username = parts[0];
            let domain = parts[2];
            let challenge = decode_hex(parts[3])?;
            let expected = decode_hex(parts[4])?;
            let blob = decode_hex(parts[5])?;
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let identity = format!("{}{}", username.to_uppercase(), domain);
            let identity_utf16: Vec<u8> = identity.encode_utf16()
                .flat_map(u16::to_le_bytes).collect();
            let response_key = crate::legacy_hash_compat::hmac_md5(&nt_hash, &identity_utf16)?;
            let mut proof_input = challenge;
            proof_input.extend_from_slice(&blob);
            let actual = crate::legacy_hash_compat::hmac_md5(&response_key, &proof_input)?;
            Ok(constant_time_eq(&actual, &expected))
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            let expected = decode_hex(parts[2])?;
            let ap_mac = decode_hex(parts[3])?;
            let client_mac = decode_hex(parts[4])?;
            let ssid = decode_hex(parts[5])?;
            let mut pmk = [0u8; 32];
            if candidate.len() == 64 && all_hex(candidate) {
                pmk.copy_from_slice(&decode_hex(candidate)?);
            } else {
                let password = candidate.as_bytes();
                if !(8..=63).contains(&password.len()) {
                    return Ok(false);
                }
                pbkdf2::pbkdf2_hmac::<Sha1>(password, &ssid, 4096, &mut pmk);
            }
            let mut pmkid_input = b"PMK Name".to_vec();
            pmkid_input.extend_from_slice(&ap_mac);
            pmkid_input.extend_from_slice(&client_mac);
            let actual = crate::legacy_hash_compat::hmac_sha1(&pmk, &pmkid_input)?;
            Ok(constant_time_eq(&actual[..16], &expected))
        }
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
}
).collect();
    if parts.len() != 4 || parts[0] != prefix {
        return Err(anyhow!("invalid Django PBKDF2 target"));
    }
    let rounds: u32 = parts[1].parse()
        .map_err(|_| anyhow!("invalid Django PBKDF2 iteration count"))?;
    if !(1..=1_000_000).contains(&rounds) {
        return Err(anyhow!("Django PBKDF2 work factor exceeds the supported bound"));
    }
    if parts[2].is_empty() || parts[2].len() > 256 {
        return Err(anyhow!("invalid Django PBKDF2 salt"));
    }
    let checksum = decode_base64(parts[3])?;
    if checksum.len() != digest_len {
        return Err(anyhow!("invalid Django PBKDF2 checksum length"));
    }
    Ok(())
}

fn pbkdf2_mcf_parameters(
    algorithm: &str,
    target: &str,
) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let (identifier, digest_len) = match algorithm {
        "pbkdf2_sha1" => ("pbkdf2", 20),
        "pbkdf2_sha256" => ("pbkdf2-sha256", 32),
        "pbkdf2_sha512" => ("pbkdf2-sha512", 64),
        _ => return Err(anyhow!("unsupported PBKDF2 MCF format: {algorithm}")),
    };
    if !target.is_ascii() || target.len() > 1_500 {
        return Err(anyhow!("PBKDF2 MCF target exceeds the input limit"));
    }
    let parts: Vec<&str> = target.split('
pub(crate) fn validate_target(algorithm: &str, target: &str) -> Result<()> {
    match algorithm {
        "joomla_md5" => {
            let (digest, salt) = target.split_once(':')
                .ok_or_else(|| anyhow!("Joomla target must use digest:salt syntax"))?;
            if digest.len() != 32 || !all_hex(digest) || salt.is_empty()
                || salt.len() > 64 || salt.chars().any(|ch| matches!(ch, ':' | '\r' | '\n')) {
                return Err(anyhow!("invalid Joomla salted-MD5 target"));
            }
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            if parts.len() != 3 || parts[0] != "sha1" || parts[1].is_empty()
                || parts[1].len() > 256 || parts[2].len() != 40 || !all_hex(parts[2]) {
                return Err(anyhow!("invalid Django SHA-1 target"));
            }
        }
        "django_pbkdf2_sha256" => validate_django_pbkdf2(target, "pbkdf2_sha256", 32)?,
        "django_pbkdf2_sha1" => validate_django_pbkdf2(target, "pbkdf2_sha1", 20)?,
        "drupal7" => { drupal7_parameters(target)?; }
        "aspnet_identity_v3" => {
            if target.is_empty() || target.len() > 256 {
                return Err(anyhow!("invalid ASP.NET Identity V3 target length"));
            }
            let payload = decode_base64(target)?;
            if payload.len() < 45 || payload[0] != 1 {
                return Err(anyhow!("invalid ASP.NET Identity V3 payload"));
            }
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            if prf > 2 || !(1..=1_000_000).contains(&rounds)
                || !(16..=64).contains(&salt_len) {
                return Err(anyhow!("ASP.NET Identity V3 parameters exceed supported bounds"));
            }
            let subkey_len = payload.len().saturating_sub(13 + salt_len);
            if !(16..=64).contains(&subkey_len) {
                return Err(anyhow!("invalid ASP.NET Identity V3 subkey length"));
            }
        }
        "netntlmv2" => {
            if target.len() > 16_384 {
                return Err(anyhow!("NetNTLMv2 target exceeds the input limit"));
            }
            let parts: Vec<&str> = target.split(':').collect();
            if parts.len() != 6 || !parts[1].is_empty()
                || parts[0].is_empty() || parts[0].len() > 256
                || parts[2].len() > 256 || parts[3].len() != 16
                || parts[4].len() != 32 || parts[5].len() < 64
                || parts[5].len() > 8192 || parts[5].len() % 2 != 0
                || !parts[5].to_ascii_lowercase().starts_with("01010000") {
                return Err(anyhow!("invalid NetNTLMv2 capture structure"));
            }
            for field in [parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid NetNTLMv2 hexadecimal field"));
                }
            }
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            if parts.len() != 9 || parts[0] != "WPA" || parts[1] != "01"
                || !parts[6].is_empty() || !parts[7].is_empty() || !parts[8].is_empty()
                || parts[2].len() != 32 || parts[3].len() != 12 || parts[4].len() != 12
                || !(2..=64).contains(&parts[5].len()) || parts[5].len() % 2 != 0 {
                return Err(anyhow!("invalid WPA PMKID 22000 record"));
            }
            for field in [parts[2], parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid WPA PMKID hexadecimal field"));
                }
            }
        }
        _ => return Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
    Ok(())
}

pub(crate) fn verify_candidate(algorithm: &str, candidate: &str, target: &str) -> Result<bool> {
    validate_target(algorithm, target)?;
    match algorithm {
        "joomla_md5" => {
            let (expected, salt) = target.split_once(':').unwrap();
            let mut input = Vec::with_capacity(candidate.len() + salt.len());
            input.extend_from_slice(candidate.as_bytes());
            input.extend_from_slice(salt.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("md5", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(expected)?))
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            let mut input = Vec::with_capacity(parts[1].len() + candidate.len());
            input.extend_from_slice(parts[1].as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("sha1", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(parts[2])?))
        }
        "django_pbkdf2_sha256" | "django_pbkdf2_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            let rounds: u32 = parts[1].parse()?;
            let salt = parts[2].as_bytes();
            let expected = decode_base64(parts[3])?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            if algorithm == "django_pbkdf2_sha256" {
                pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual);
            } else {
                pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual);
            }
            Ok(constant_time_eq(&actual, &expected))
        }
        "drupal7" => {
            let (count_log2, salt, _) = drupal7_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut input = Vec::with_capacity(salt.len() + candidate.len());
            input.extend_from_slice(salt.as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let mut digest = Sha512::digest(input).to_vec();
            for _ in 0..(1u32 << count_log2) {
                let mut next = Vec::with_capacity(digest.len() + candidate.len());
                next.extend_from_slice(&digest);
                next.extend_from_slice(candidate.as_bytes());
                digest = Sha512::digest(next).to_vec();
            }
            let checksum = drupal7_crypt64(&digest);
            let rendered = format!("{}{}", &target[..12], &checksum[..43]);
            Ok(constant_time_eq(rendered.as_bytes(), target.as_bytes()))
        }
        "aspnet_identity_v3" => {
            let payload = decode_base64(target)?;
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            let salt = &payload[13..13 + salt_len];
            let expected = &payload[13 + salt_len..];
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            match prf {
                0 => pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual),
                1 => pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual),
                2 => pbkdf2::pbkdf2_hmac::<Sha512>(candidate.as_bytes(), salt, rounds, &mut actual),
                _ => return Ok(false),
            }
            Ok(constant_time_eq(&actual, expected))
        }
        "netntlmv2" => {
            let parts: Vec<&str> = target.split(':').collect();
            let username = parts[0];
            let domain = parts[2];
            let challenge = decode_hex(parts[3])?;
            let expected = decode_hex(parts[4])?;
            let blob = decode_hex(parts[5])?;
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let identity = format!("{}{}", username.to_uppercase(), domain);
            let identity_utf16: Vec<u8> = identity.encode_utf16()
                .flat_map(u16::to_le_bytes).collect();
            let response_key = crate::legacy_hash_compat::hmac_md5(&nt_hash, &identity_utf16)?;
            let mut proof_input = challenge;
            proof_input.extend_from_slice(&blob);
            let actual = crate::legacy_hash_compat::hmac_md5(&response_key, &proof_input)?;
            Ok(constant_time_eq(&actual, &expected))
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            let expected = decode_hex(parts[2])?;
            let ap_mac = decode_hex(parts[3])?;
            let client_mac = decode_hex(parts[4])?;
            let ssid = decode_hex(parts[5])?;
            let mut pmk = [0u8; 32];
            if candidate.len() == 64 && all_hex(candidate) {
                pmk.copy_from_slice(&decode_hex(candidate)?);
            } else {
                let password = candidate.as_bytes();
                if !(8..=63).contains(&password.len()) {
                    return Ok(false);
                }
                pbkdf2::pbkdf2_hmac::<Sha1>(password, &ssid, 4096, &mut pmk);
            }
            let mut pmkid_input = b"PMK Name".to_vec();
            pmkid_input.extend_from_slice(&ap_mac);
            pmkid_input.extend_from_slice(&client_mac);
            let actual = crate::legacy_hash_compat::hmac_sha1(&pmk, &pmkid_input)?;
            Ok(constant_time_eq(&actual[..16], &expected))
        }
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
}
).collect();
    if parts.len() != 5 || !parts[0].is_empty() || parts[1] != identifier {
        return Err(anyhow!("invalid PBKDF2 MCF identifier or structure"));
    }
    let rounds: u32 = parts[2]
        .parse()
        .map_err(|_| anyhow!("invalid PBKDF2 MCF iteration count"))?;
    if !(1..=1_000_000).contains(&rounds) || rounds.to_string() != parts[2] {
        return Err(anyhow!("PBKDF2 MCF work factor exceeds the supported bound"));
    }
    let salt = decode_ab64(parts[3])?;
    if salt.len() > 1_024 {
        return Err(anyhow!("PBKDF2 MCF salt exceeds the 1 KiB limit"));
    }
    let checksum = decode_ab64(parts[4])?;
    if checksum.len() != digest_len {
        return Err(anyhow!("invalid PBKDF2 MCF checksum length"));
    }
    Ok((rounds, salt, checksum))
}

pub(crate) fn validate_target(algorithm: &str, target: &str) -> Result<()> {
    match algorithm {
        "joomla_md5" => {
            let (digest, salt) = target.split_once(':')
                .ok_or_else(|| anyhow!("Joomla target must use digest:salt syntax"))?;
            if digest.len() != 32 || !all_hex(digest) || salt.is_empty()
                || salt.len() > 64 || salt.chars().any(|ch| matches!(ch, ':' | '\r' | '\n')) {
                return Err(anyhow!("invalid Joomla salted-MD5 target"));
            }
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            if parts.len() != 3 || parts[0] != "sha1" || parts[1].is_empty()
                || parts[1].len() > 256 || parts[2].len() != 40 || !all_hex(parts[2]) {
                return Err(anyhow!("invalid Django SHA-1 target"));
            }
        }
        "django_pbkdf2_sha256" => validate_django_pbkdf2(target, "pbkdf2_sha256", 32)?,
        "django_pbkdf2_sha1" => validate_django_pbkdf2(target, "pbkdf2_sha1", 20)?,
        "drupal7" => { drupal7_parameters(target)?; }
        "aspnet_identity_v3" => {
            if target.is_empty() || target.len() > 256 {
                return Err(anyhow!("invalid ASP.NET Identity V3 target length"));
            }
            let payload = decode_base64(target)?;
            if payload.len() < 45 || payload[0] != 1 {
                return Err(anyhow!("invalid ASP.NET Identity V3 payload"));
            }
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            if prf > 2 || !(1..=1_000_000).contains(&rounds)
                || !(16..=64).contains(&salt_len) {
                return Err(anyhow!("ASP.NET Identity V3 parameters exceed supported bounds"));
            }
            let subkey_len = payload.len().saturating_sub(13 + salt_len);
            if !(16..=64).contains(&subkey_len) {
                return Err(anyhow!("invalid ASP.NET Identity V3 subkey length"));
            }
        }
        "netntlmv2" => {
            if target.len() > 16_384 {
                return Err(anyhow!("NetNTLMv2 target exceeds the input limit"));
            }
            let parts: Vec<&str> = target.split(':').collect();
            if parts.len() != 6 || !parts[1].is_empty()
                || parts[0].is_empty() || parts[0].len() > 256
                || parts[2].len() > 256 || parts[3].len() != 16
                || parts[4].len() != 32 || parts[5].len() < 64
                || parts[5].len() > 8192 || parts[5].len() % 2 != 0
                || !parts[5].to_ascii_lowercase().starts_with("01010000") {
                return Err(anyhow!("invalid NetNTLMv2 capture structure"));
            }
            for field in [parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid NetNTLMv2 hexadecimal field"));
                }
            }
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            if parts.len() != 9 || parts[0] != "WPA" || parts[1] != "01"
                || !parts[6].is_empty() || !parts[7].is_empty() || !parts[8].is_empty()
                || parts[2].len() != 32 || parts[3].len() != 12 || parts[4].len() != 12
                || !(2..=64).contains(&parts[5].len()) || parts[5].len() % 2 != 0 {
                return Err(anyhow!("invalid WPA PMKID 22000 record"));
            }
            for field in [parts[2], parts[3], parts[4], parts[5]] {
                if !all_hex(field) {
                    return Err(anyhow!("invalid WPA PMKID hexadecimal field"));
                }
            }
        }
        _ => return Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
    Ok(())
}

pub(crate) fn verify_candidate(algorithm: &str, candidate: &str, target: &str) -> Result<bool> {
    validate_target(algorithm, target)?;
    match algorithm {
        "joomla_md5" => {
            let (expected, salt) = target.split_once(':').unwrap();
            let mut input = Vec::with_capacity(candidate.len() + salt.len());
            input.extend_from_slice(candidate.as_bytes());
            input.extend_from_slice(salt.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("md5", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(expected)?))
        }
        "django_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            let mut input = Vec::with_capacity(parts[1].len() + candidate.len());
            input.extend_from_slice(parts[1].as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let actual = crate::legacy_hash_compat::digest_hex("sha1", &input)?;
            Ok(constant_time_eq(&decode_hex(&actual)?, &decode_hex(parts[2])?))
        }
        "django_pbkdf2_sha256" | "django_pbkdf2_sha1" => {
            let parts: Vec<&str> = target.split('$').collect();
            let rounds: u32 = parts[1].parse()?;
            let salt = parts[2].as_bytes();
            let expected = decode_base64(parts[3])?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            if algorithm == "django_pbkdf2_sha256" {
                pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual);
            } else {
                pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual);
            }
            Ok(constant_time_eq(&actual, &expected))
        }
        "drupal7" => {
            let (count_log2, salt, _) = drupal7_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut input = Vec::with_capacity(salt.len() + candidate.len());
            input.extend_from_slice(salt.as_bytes());
            input.extend_from_slice(candidate.as_bytes());
            let mut digest = Sha512::digest(input).to_vec();
            for _ in 0..(1u32 << count_log2) {
                let mut next = Vec::with_capacity(digest.len() + candidate.len());
                next.extend_from_slice(&digest);
                next.extend_from_slice(candidate.as_bytes());
                digest = Sha512::digest(next).to_vec();
            }
            let checksum = drupal7_crypt64(&digest);
            let rendered = format!("{}{}", &target[..12], &checksum[..43]);
            Ok(constant_time_eq(rendered.as_bytes(), target.as_bytes()))
        }
        "aspnet_identity_v3" => {
            let payload = decode_base64(target)?;
            let prf = u32::from_be_bytes(payload[1..5].try_into()?);
            let rounds = u32::from_be_bytes(payload[5..9].try_into()?);
            let salt_len = u32::from_be_bytes(payload[9..13].try_into()?) as usize;
            let salt = &payload[13..13 + salt_len];
            let expected = &payload[13 + salt_len..];
            if candidate.len() > 512 {
                return Ok(false);
            }
            let mut actual = vec![0u8; expected.len()];
            match prf {
                0 => pbkdf2::pbkdf2_hmac::<Sha1>(candidate.as_bytes(), salt, rounds, &mut actual),
                1 => pbkdf2::pbkdf2_hmac::<Sha256>(candidate.as_bytes(), salt, rounds, &mut actual),
                2 => pbkdf2::pbkdf2_hmac::<Sha512>(candidate.as_bytes(), salt, rounds, &mut actual),
                _ => return Ok(false),
            }
            Ok(constant_time_eq(&actual, expected))
        }
        "netntlmv2" => {
            let parts: Vec<&str> = target.split(':').collect();
            let username = parts[0];
            let domain = parts[2];
            let challenge = decode_hex(parts[3])?;
            let expected = decode_hex(parts[4])?;
            let blob = decode_hex(parts[5])?;
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let identity = format!("{}{}", username.to_uppercase(), domain);
            let identity_utf16: Vec<u8> = identity.encode_utf16()
                .flat_map(u16::to_le_bytes).collect();
            let response_key = crate::legacy_hash_compat::hmac_md5(&nt_hash, &identity_utf16)?;
            let mut proof_input = challenge;
            proof_input.extend_from_slice(&blob);
            let actual = crate::legacy_hash_compat::hmac_md5(&response_key, &proof_input)?;
            Ok(constant_time_eq(&actual, &expected))
        }
        "wpa_pmkid" => {
            let parts: Vec<&str> = target.split('*').collect();
            let expected = decode_hex(parts[2])?;
            let ap_mac = decode_hex(parts[3])?;
            let client_mac = decode_hex(parts[4])?;
            let ssid = decode_hex(parts[5])?;
            let mut pmk = [0u8; 32];
            if candidate.len() == 64 && all_hex(candidate) {
                pmk.copy_from_slice(&decode_hex(candidate)?);
            } else {
                let password = candidate.as_bytes();
                if !(8..=63).contains(&password.len()) {
                    return Ok(false);
                }
                pbkdf2::pbkdf2_hmac::<Sha1>(password, &ssid, 4096, &mut pmk);
            }
            let mut pmkid_input = b"PMK Name".to_vec();
            pmkid_input.extend_from_slice(&ap_mac);
            pmkid_input.extend_from_slice(&client_mac);
            let actual = crate::legacy_hash_compat::hmac_sha1(&pmk, &pmkid_input)?;
            Ok(constant_time_eq(&actual[..16], &expected))
        }
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
}
