use aes::Aes128;
use base64::{engine::general_purpose::STANDARD, Engine};
use cmac::Cmac;
use digest::Digest;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use argon2::{
    Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version,
};
use scrypt::{
    password_hash::{phc::PasswordHash, PasswordVerifier},
    Params as ScryptParams, Scrypt,
};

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
    let parts: Vec<&str> = target.split('$').collect();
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
    let parts: Vec<&str> = target.split('$').collect();
    if parts.len() != 5 || !parts[0].is_empty() || parts[1] != identifier {
        return Err(anyhow!("invalid PBKDF2 MCF identifier or structure"));
    }
    let rounds: u32 = parts[2].parse()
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

fn scrypt_parameters(target: &str) -> Result<(PasswordHash, ScryptParams)> {
    if !target.is_ascii() || target.len() > 512 {
        return Err(anyhow!("scrypt target must be an ASCII PHC string no longer than 512 bytes"));
    }
    let parsed = PasswordHash::new(target)
        .map_err(|_| anyhow!("invalid scrypt PHC target"))?;
    if parsed.algorithm.as_str() != "scrypt" || parsed.version.is_some() {
        return Err(anyhow!("scrypt target must use the scrypt PHC identifier without a version"));
    }
    let params = ScryptParams::try_from(&parsed)
        .map_err(|_| anyhow!("invalid scrypt PHC parameters"))?;
    if !(1..=16).contains(&params.log_n())
        || !(1..=8).contains(&params.r())
        || !(1..=2).contains(&params.p())
    {
        return Err(anyhow!("scrypt work factors exceed supported bounds (ln 1-16, r 1-8, p 1-2)"));
    }
    let salt_len = parsed.salt.as_ref().map(|salt| salt.len()).unwrap_or(0);
    let output_len = parsed.hash.as_ref().map(|hash| hash.as_bytes().len()).unwrap_or(0);
    if !(8..=64).contains(&salt_len) || !(16..=64).contains(&output_len) {
        return Err(anyhow!("scrypt salt or derived-key length is outside supported bounds"));
    }
    Ok((parsed, params))
}

fn argon2_parameters(
    target: &str,
) -> Result<(PasswordHash, Argon2Algorithm, Argon2Version, Argon2Params)> {
    if !target.is_ascii() || target.len() > 1_024 {
        return Err(anyhow!("Argon2 target must be an ASCII PHC string no longer than 1024 bytes"));
    }
    let parsed = PasswordHash::new(target)
        .map_err(|_| anyhow!("invalid Argon2 PHC target"))?;
    let algorithm = match parsed.algorithm.as_str() {
        "argon2id" => Argon2Algorithm::Argon2id,
        "argon2i" => Argon2Algorithm::Argon2i,
        "argon2d" => Argon2Algorithm::Argon2d,
        _ => return Err(anyhow!("unsupported Argon2 PHC variant")),
    };
    let version = match parsed.version.unwrap_or(19) {
        16 => Argon2Version::V0x10,
        19 => Argon2Version::V0x13,
        _ => return Err(anyhow!("unsupported Argon2 version")),
    };
    let params = Argon2Params::try_from(&parsed)
        .map_err(|_| anyhow!("invalid Argon2 PHC parameters"))?;
    if !(1..=3).contains(&params.t_cost())
        || !(1..=65_536).contains(&params.m_cost())
        || !(1..=4).contains(&params.p_cost())
    {
        return Err(anyhow!("Argon2 work factors exceed supported bounds (t 1-3, m 1-65536 KiB, p 1-4)"));
    }
    let salt_len = parsed.salt.as_ref().map(|salt| salt.len()).unwrap_or(0);
    let output_len = parsed.hash.as_ref().map(|hash| hash.as_bytes().len()).unwrap_or(0);
    if !(8..=64).contains(&salt_len) || !(16..=64).contains(&output_len) {
        return Err(anyhow!("Argon2 salt or derived-key length is outside supported bounds"));
    }
    Ok((parsed, algorithm, version, params))
}

fn wpa_eapol_parameters(
    target: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u8)> {
    if !target.is_ascii() || target.len() > 16_384 {
        return Err(anyhow!("WPA EAPOL target exceeds the 16 KiB input limit"));
    }
    let parts: Vec<&str> = target.split('*').collect();
    if parts.len() != 9 || parts[0] != "WPA" || parts[1] != "02" {
        return Err(anyhow!("invalid WPA EAPOL 22000 record structure"));
    }
    let mic = decode_hex(parts[2])?;
    let ap_mac = decode_hex(parts[3])?;
    let client_mac = decode_hex(parts[4])?;
    let ssid = decode_hex(parts[5])?;
    let anonce = decode_hex(parts[6])?;
    let eapol = decode_hex(parts[7])?;
    let message_pair = u8::from_str_radix(parts[8], 16)
        .map_err(|_| anyhow!("invalid WPA EAPOL message-pair byte"))?;
    if mic.len() != 16 || ap_mac.len() != 6 || client_mac.len() != 6
        || !(1..=32).contains(&ssid.len()) || anonce.len() != 32
        || !(99..=4_096).contains(&eapol.len())
    {
        return Err(anyhow!("WPA EAPOL field length is outside supported bounds"));
    }
    let pair_type = message_pair & 0x07;
    if pair_type != 0 && pair_type != 2 {
        return Err(anyhow!("WPA EAPOL message-pair variant is not supported"));
    }
    if eapol[0] == 0 || eapol[0] > 3 || eapol[1] != 3
        || u16::from_be_bytes([eapol[2], eapol[3]]) as usize != eapol.len() - 4
        || !matches!(eapol[4], 1 | 2 | 254)
        || u16::from_be_bytes([eapol[97], eapol[98]]) as usize != eapol.len() - 99
    {
        return Err(anyhow!("invalid WPA EAPOL-Key frame structure"));
    }
    let key_info = u16::from_be_bytes([eapol[5], eapol[6]]);
    let key_version = (key_info & 0x0007) as u8;
    if !(1..=3).contains(&key_version) || key_info & 0x0008 == 0
        || key_info & 0x0100 == 0
    {
        return Err(anyhow!("unsupported WPA EAPOL key descriptor flags"));
    }
    let snonce = &eapol[17..49];
    if anonce.iter().all(|byte| *byte == 0)
        || snonce.iter().all(|byte| *byte == 0)
    {
        return Err(anyhow!("WPA EAPOL nonce fields must be nonzero"));
    }
    Ok((mic, ap_mac, client_mac, ssid, anonce, eapol, key_version))
}

fn verify_wpa_eapol_candidate(candidate: &str, target: &str) -> Result<bool> {
    let (expected_mic, ap_mac, client_mac, ssid, anonce, eapol, key_version) =
        wpa_eapol_parameters(target)?;
    if candidate.len() > 512 {
        return Ok(false);
    }
    let password = candidate.as_bytes();
    let mut pmk = [0u8; 32];
    if candidate.len() == 64 && all_hex(candidate) {
        pmk.copy_from_slice(&decode_hex(candidate)?);
    } else if (8..=63).contains(&password.len()) {
        pbkdf2::pbkdf2_hmac::<Sha1>(password, &ssid, 4_096, &mut pmk);
    } else {
        return Ok(false);
    }

    let snonce = &eapol[17..49];
    let mut context = b"Pairwise key expansion\0".to_vec();
    if ap_mac <= client_mac {
        context.extend_from_slice(&ap_mac);
        context.extend_from_slice(&client_mac);
    } else {
        context.extend_from_slice(&client_mac);
        context.extend_from_slice(&ap_mac);
    }
    if anonce.as_slice() <= snonce {
        context.extend_from_slice(&anonce);
        context.extend_from_slice(snonce);
    } else {
        context.extend_from_slice(snonce);
        context.extend_from_slice(&anonce);
    }

    let mut ptk = Vec::with_capacity(128);
    for counter in 0u8..4 {
        let mut input = context.clone();
        input.push(counter);
        if key_version == 3 {
            let mut mac = Hmac::<Sha256>::new_from_slice(&pmk)
                .map_err(|_| anyhow!("invalid WPA PMK"))?;
            mac.update(&input);
            ptk.extend_from_slice(&mac.finalize().into_bytes());
        } else {
            let mut mac = Hmac::<Sha1>::new_from_slice(&pmk)
                .map_err(|_| anyhow!("invalid WPA PMK"))?;
            mac.update(&input);
            ptk.extend_from_slice(&mac.finalize().into_bytes());
        }
    }
    ptk.truncate(64);
    let mut mic_input = eapol.clone();
    mic_input[81..97].fill(0);
    let kck = &ptk[..16];
    let actual_mic = match key_version {
        1 => {
            let mut mac = Hmac::<Md5>::new_from_slice(kck)
                .map_err(|_| anyhow!("invalid WPA KCK"))?;
            mac.update(&mic_input);
            mac.finalize().into_bytes().to_vec()
        }
        2 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(kck)
                .map_err(|_| anyhow!("invalid WPA KCK"))?;
            mac.update(&mic_input);
            mac.finalize().into_bytes()[..16].to_vec()
        }
        3 => {
            let mut mac = Cmac::<Aes128>::new_from_slice(kck)
                .map_err(|_| anyhow!("invalid WPA KCK"))?;
            mac.update(&mic_input);
            mac.finalize().into_bytes().to_vec()
        }
        _ => return Ok(false),
    };
    Ok(constant_time_eq(&actual_mic[..16], &expected_mic))
}

fn kerberos_parameters(
    algorithm: &str,
    target: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if !target.is_ascii() || target.len() > 16_384 {
        return Err(anyhow!("Kerberos etype-23 target exceeds the 16 KiB input limit"));
    }
    let parts: Vec<&str> = target.split('    match algorithm {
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
        "netntlmv1" => {
            if target.len() > 2_048 {
                return Err(anyhow!("NetNTLMv1 target exceeds the input limit"));
            }
            let parts: Vec<&str> = target.split(':').collect();
            if parts.len() != 5 || !parts[1].is_empty()
                || parts[0].is_empty() || parts[0].len() > 256
                || parts[2].len() > 256
                || !matches!(parts[3].len(), 16 | 32)
                || parts[4].len() != 48
                || !all_hex(parts[3]) || !all_hex(parts[4]) {
                return Err(anyhow!("invalid NetNTLMv1 capture structure"));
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
        "wpa_eapol" => { wpa_eapol_parameters(target)?; }
        "krb5tgs" | "krb5asrep" => { kerberos_parameters(algorithm, target)?; }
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
        "pbkdf2_sha1" | "pbkdf2_sha256" | "pbkdf2_sha512" => {
            pbkdf2_mcf_parameters(algorithm, target)?;
        }
        "scrypt" => { scrypt_parameters(target)?; }
        "argon2" => { argon2_parameters(target)?; }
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
        "netntlmv1" => {
            let parts: Vec<&str> = target.split(':').collect();
            let challenge_data = decode_hex(parts[3])?;
            if candidate.encode_utf16().count().saturating_mul(2) > 512 {
                return Ok(false);
            }
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let actual = crate::legacy_hash_compat::netntlmv1_response(&nt_hash, &challenge_data)?;
            let expected = decode_hex(parts[4])?;
            Ok(constant_time_eq(&actual, &expected))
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
        "wpa_eapol" => verify_wpa_eapol_candidate(candidate, target),
        "krb5tgs" | "krb5asrep" => verify_kerberos_candidate(algorithm, candidate, target),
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
        "scrypt" => {
            let (parsed, _) = scrypt_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            Ok(Scrypt::default().verify_password(candidate.as_bytes(), &parsed).is_ok())
        }
        "argon2" => {
            let (parsed, algorithm, version, params) = argon2_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            Ok(Argon2::new(algorithm, version, params)
                .verify_password(candidate.as_bytes(), &parsed).is_ok())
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
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
}
).collect();
    if parts.len() < 3 || !parts[0].is_empty() || parts[1] != algorithm {
        return Err(anyhow!("invalid Kerberos etype-23 record structure"));
    }

    let mut fields: Option<(&str, &str)> = None;
    if parts[2] == "23" {
        if algorithm == "krb5tgs" {
            if parts.len() == 8 && parts[3].starts_with('*') && parts[5].ends_with('*') {
                fields = Some((parts[6], parts[7]));
            } else if parts.len() == 7 && !parts[4].is_empty() {
                fields = Some((parts[5], parts[6]));
            } else if parts.len() == 5 {
                fields = Some((parts[3], parts[4]));
            }
        } else if parts.len() == 7 && !parts[4].is_empty() {
            fields = Some((parts[5], parts[6]));
        } else if parts.len() == 5 {
            if let Some((_, checksum)) = parts[3].rsplit_once(':') {
                fields = Some((checksum, parts[4]));
            }
        }
    }
    if fields.is_none() && parts.len() == 4 {
        if let Some((_, checksum)) = parts[2].rsplit_once(':') {
            fields = Some((checksum, parts[3]));
        }
    }
    let (checksum_text, edata2_text) =
        fields.ok_or_else(|| anyhow!("invalid Kerberos etype-23 record structure"))?;
    let checksum = decode_hex(checksum_text)?;
    let edata2 = decode_hex(edata2_text)?;
    if checksum.len() != 16 {
        return Err(anyhow!("Kerberos checksum must contain 32 hexadecimal characters"));
    }
    if !(32..=8_192).contains(&edata2.len()) {
        return Err(anyhow!("Kerberos edata2 must contain 64-16,384 hexadecimal characters"));
    }
    let usage = match algorithm {
        "krb5tgs" => vec![2, 0, 0, 0],
        "krb5asrep" => vec![8, 0, 0, 0],
        _ => return Err(anyhow!("unsupported Kerberos etype-23 format")),
    };
    Ok((usage, checksum, edata2))
}

fn rc4_crypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if key.is_empty() {
        return Err(anyhow!("RC4 key must not be empty"));
    }
    let mut state = [0u8; 256];
    for (index, value) in state.iter_mut().enumerate() {
        *value = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xff;
        state.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    let mut output = Vec::with_capacity(data.len());
    for byte in data {
        i = (i + 1) & 0xff;
        j = (j + state[i] as usize) & 0xff;
        state.swap(i, j);
        let index = (state[i] as usize + state[j] as usize) & 0xff;
        output.push(*byte ^ state[index]);
    }
    Ok(output)
}

fn verify_kerberos_candidate(
    algorithm: &str,
    candidate: &str,
    target: &str,
) -> Result<bool> {
    let (usage, checksum, edata2) = kerberos_parameters(algorithm, target)?;
    if candidate.encode_utf16().count().saturating_mul(2) > 512 {
        return Ok(false);
    }
    let nt_hash_hex = crate::legacy_hash_compat::digest_hex("ntlm", candidate.as_bytes())?;
    let nt_hash = decode_hex(&nt_hash_hex)?;
    let k1 = crate::legacy_hash_compat::hmac_md5(&nt_hash, &usage)?;
    let encryption_key = crate::legacy_hash_compat::hmac_md5(&k1, &checksum)?;
    let plaintext = rc4_crypt(&encryption_key, &edata2)?;
    let actual = crate::legacy_hash_compat::hmac_md5(&k1, &plaintext)?;
    Ok(constant_time_eq(&actual, &checksum))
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
        "netntlmv1" => {
            if target.len() > 2_048 {
                return Err(anyhow!("NetNTLMv1 target exceeds the input limit"));
            }
            let parts: Vec<&str> = target.split(':').collect();
            if parts.len() != 5 || !parts[1].is_empty()
                || parts[0].is_empty() || parts[0].len() > 256
                || parts[2].len() > 256
                || !matches!(parts[3].len(), 16 | 32)
                || parts[4].len() != 48
                || !all_hex(parts[3]) || !all_hex(parts[4]) {
                return Err(anyhow!("invalid NetNTLMv1 capture structure"));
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
        "wpa_eapol" => { wpa_eapol_parameters(target)?; }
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
        "pbkdf2_sha1" | "pbkdf2_sha256" | "pbkdf2_sha512" => {
            pbkdf2_mcf_parameters(algorithm, target)?;
        }
        "scrypt" => { scrypt_parameters(target)?; }
        "argon2" => { argon2_parameters(target)?; }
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
        "netntlmv1" => {
            let parts: Vec<&str> = target.split(':').collect();
            let challenge_data = decode_hex(parts[3])?;
            if candidate.encode_utf16().count().saturating_mul(2) > 512 {
                return Ok(false);
            }
            let nt_hash = decode_hex(&crate::digest_hex("ntlm", candidate.as_bytes())?)?;
            let actual = crate::legacy_hash_compat::netntlmv1_response(&nt_hash, &challenge_data)?;
            let expected = decode_hex(parts[4])?;
            Ok(constant_time_eq(&actual, &expected))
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
        "wpa_eapol" => verify_wpa_eapol_candidate(candidate, target),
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
        "scrypt" => {
            let (parsed, _) = scrypt_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            Ok(Scrypt::default().verify_password(candidate.as_bytes(), &parsed).is_ok())
        }
        "argon2" => {
            let (parsed, algorithm, version, params) = argon2_parameters(target)?;
            if candidate.len() > 512 {
                return Ok(false);
            }
            Ok(Argon2::new(algorithm, version, params)
                .verify_password(candidate.as_bytes(), &parsed).is_ok())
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
        _ => Err(anyhow!("unsupported encoded Rust format: {algorithm}")),
    }
}
