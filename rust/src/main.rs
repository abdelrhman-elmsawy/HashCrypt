mod db;
mod server;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use hashcrypt_rs::{
    digest_hex, identify_hash, parse_hashlist, search_bcrypt_wordlist, search_bruteforce,
    search_hashlist, search_lm_wordlist, search_phpass_wordlist, search_salted_wordlist,
    search_sha512crypt_wordlist, HashTarget, DEFAULT_CANDIDATE_BUDGET, FORMATS,
    MAX_CANDIDATE_BUDGET,
};
use rusqlite::Connection;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "hashcrypt-rs",
    version,
    about = "Native Rust hash engine for HashCrypt"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List digest algorithms available in the Rust backend.
    Formats,
    /// Compute a digest for a value.
    Hash {
        #[arg(short, long)]
        algo: String,
        value: String,
    },
    /// Alias for Hash; useful in scripts and test fixtures.
    Gen {
        #[arg(short, long)]
        algo: String,
        value: String,
    },
    /// Rank possible digest families by digest shape.
    Identify { value: String },
    /// Search one target against a bounded UTF-8 wordlist.
    Crack {
        target: String,
        #[arg(short, long)]
        algo: String,
        /// Explicit salt for supported pass+salt / salt+pass formats in dictionary or brute-force mode.
        #[arg(long)]
        salt: Option<String>,
        #[arg(
            short,
            long,
            required_unless_present = "brute",
            conflicts_with = "brute"
        )]
        wordlist: Option<PathBuf>,
        /// Optional brute-force charset. Use --lengths MIN MAX to bound its keyspace.
        #[arg(short = 'b', long)]
        brute: Option<String>,
        /// Comma-separated bounded dictionary mutation rules (capitalize,upper,lower,leetspeak,append-digits,append-years,all).
        #[arg(long, value_delimiter = ',')]
        rules: Vec<String>,
        #[arg(long, num_args = 2, value_names = ["MIN", "MAX"], default_values_t = [1usize, 6usize])]
        lengths: Vec<usize>,
        #[arg(long, default_value_t = DEFAULT_CANDIDATE_BUDGET)]
        max_candidates: usize,
        /// Encrypt recovered plaintext with the shared HCPT format before storing it.
        #[arg(long)]
        encrypt_plaintext: bool,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Search algorithm-qualified targets in one candidate pass.
    Hashlist {
        #[arg(short, long)]
        file: PathBuf,
        #[arg(short, long)]
        wordlist: PathBuf,
        #[arg(long)]
        algo: Option<String>,
        /// Encrypt recovered plaintext with the shared HCPT format before storing it.
        #[arg(long)]
        encrypt_plaintext: bool,
        /// Comma-separated bounded mutation rules for digest hashlist searches.
        #[arg(long, value_delimiter = ',')]
        rules: Vec<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Display recent audit rows from the shared SQLite database.
    History {
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Decrypt HCPT rows (passphrase is prompted without echo unless provided by environment).
        #[arg(long)]
        decrypt_plaintext: bool,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Show aggregates from the shared SQLite audit database.
    Stats {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete all audit sessions and cached wordlist metadata.
    ClearHistory {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Export shared audit history to CSV or JSON.
    Export {
        #[arg(long, value_enum, default_value_t = ExportFormat::Csv)]
        format: ExportFormat,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        limit: Option<usize>,
        /// Include plaintext explicitly retained by the Python backend.
        #[arg(long)]
        include_plaintext: bool,
        /// Decrypt HCPT rows and include their plaintext values.
        #[arg(long)]
        decrypt_plaintext: bool,
        /// Restrict export to a canonical algorithm name.
        #[arg(long)]
        algo: Option<String>,
        /// Filter by all, recovered, or failed.
        #[arg(long, default_value = "all")]
        status: String,
        /// Case-insensitive substring in the target hash.
        #[arg(long)]
        query: Option<String>,
        /// Inclusive lower UTC date, YYYY-MM-DD.
        #[arg(long)]
        from_date: Option<String>,
        /// Inclusive upper UTC date, YYYY-MM-DD.
        #[arg(long)]
        to_date: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Start a loopback-only Axum API (no remote authentication is configured).
    Serve {
        #[arg(long, default_value = "127.0.0.1:5001")]
        bind: SocketAddr,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Csv,
    Json,
}

fn encryption_passphrase() -> Result<String> {
    let passphrase = match env::var("HASHCRYPT_ENCRYPTION_PASSPHRASE") {
        Ok(value) => value,
        Err(_) => rpassword::prompt_password("Audit encryption passphrase: ")?,
    };
    hashcrypt_rs::crypto::validate_passphrase(&passphrase)?;
    Ok(passphrase)
}

fn read_wordlist(path: &Path) -> Result<Vec<String>> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("could not read wordlist metadata: {}", path.display()))?;
    if metadata.len() > 10 * 1024 * 1024 {
        return Err(anyhow!("wordlist exceeds the 10 MiB size limit"));
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("wordlist must be valid UTF-8: {}", path.display()))?;
    let mut words = Vec::new();
    for line in raw.lines() {
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        words.push(value.to_string());
        if words.len() > 250_000 {
            return Err(anyhow!("wordlist exceeds the 250,000-entry limit"));
        }
    }
    if words.is_empty() {
        return Err(anyhow!("wordlist contains no usable candidates"));
    }
    Ok(words)
}

fn open_audit(path: Option<&Path>) -> Result<Connection> {
    db::open(path)
}

fn print_formats() {
    println!("Rust backend formats:");
    for format in FORMATS {
        println!("  {format}");
    }
    println!("  bcrypt (adaptive)");
    println!("  md5crypt (adaptive)");
    println!("  sha256crypt (adaptive)");
    println!("  sha512crypt (adaptive)");
    println!("  phpass (adaptive)");
    println!("  lm (legacy adaptive)");
    for format in hashcrypt_rs::ENCODED_FORMATS {
        println!("  {format} (encoded candidate search)");
    }
    println!("\nNote: bcrypt, md5crypt, sha256crypt, sha512crypt, phpass, and LM support bounded dictionary, hashlist, and brute-force candidate search (128 candidates per target); bcrypt cost is capped at 12, MD5-crypt uses its fixed 1,000 rounds, sha256crypt/sha512crypt rounds are capped at 1,000,000, and phpass rounds at 13. Encoded formats are also limited to 128 candidates per target. LM is legacy-only and accepts full or first-half hashes.");
}

fn print_history(rows: &[db::AuditRow], include_plaintext: bool) {
    println!(
        "{:<6} {:<23} {:<12} {:<9} {:>10}  {}",
        "ID", "UTC", "ALGORITHM", "RESULT", "ATTEMPTS", "TARGET"
    );
    for row in rows {
        println!(
            "{:<6} {:<23} {:<12} {:<9} {:>10}  {}",
            row.id,
            row.ts_utc,
            row.hash_algo,
            if row.found { "recovered" } else { "failed" },
            row.attempts,
            row.target_hash
        );
        if include_plaintext {
            if let Some(value) = &row.plaintext {
                println!("       plaintext: {value:?}");
            }
        }
    }
}

fn formula_safe(value: &str) -> String {
    let probe = value
        .trim_start_matches(|character: char| character.is_whitespace() || character.is_control());
    if matches!(probe.chars().next(), Some('=' | '+' | '-' | '@')) {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn export_history(
    rows: &[db::AuditRow],
    format: ExportFormat,
    output: Option<&Path>,
    include_plaintext: bool,
) -> Result<()> {
    let rendered = match format {
        ExportFormat::Json => {
            let mut safe_rows = rows.to_vec();
            if !include_plaintext {
                for row in &mut safe_rows {
                    row.plaintext = None;
                }
            }
            serde_json::to_string_pretty(&safe_rows)? + "\n"
        }
        ExportFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            writer.write_record([
                "id",
                "ts_utc",
                "hash_algo",
                "target_hash",
                "method",
                "found",
                "plaintext",
                "plaintext_encrypted",
                "attempts",
                "total_candidates",
                "elapsed_sec",
                "rate_hps",
                "workers",
                "engine",
                "wordlist",
                "salt_used",
                "user_note",
            ])?;
            for row in rows {
                writer.write_record([
                    row.id.to_string(),
                    formula_safe(&row.ts_utc),
                    formula_safe(&row.hash_algo),
                    formula_safe(&row.target_hash),
                    formula_safe(&row.method),
                    if row.found {
                        "recovered".to_string()
                    } else {
                        "failed".to_string()
                    },
                    if include_plaintext {
                        row.plaintext
                            .as_deref()
                            .map(formula_safe)
                            .unwrap_or_default()
                    } else {
                        String::new()
                    },
                    row.plaintext_encrypted.to_string(),
                    row.attempts.to_string(),
                    row.total_candidates.to_string(),
                    row.elapsed_sec.to_string(),
                    row.rate_hps.to_string(),
                    row.workers.to_string(),
                    formula_safe(&row.engine),
                    row.wordlist
                        .as_deref()
                        .map(formula_safe)
                        .unwrap_or_default(),
                    row.salt_used
                        .as_deref()
                        .map(formula_safe)
                        .unwrap_or_default(),
                    row.user_note
                        .as_deref()
                        .map(formula_safe)
                        .unwrap_or_default(),
                ])?;
            }
            String::from_utf8(writer.into_inner()?)?
        }
    };

    if let Some(path) = output {
        fs::write(path, rendered)
            .with_context(|| format!("could not write export: {}", path.display()))?;
    } else {
        io::stdout().write_all(rendered.as_bytes())?;
    }
    Ok(())
}

fn execute_bruteforce(
    algorithm: &str,
    target: &str,
    charset: &str,
    lengths: &[usize],
    candidate_budget: usize,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    if lengths.len() != 2 {
        return Err(anyhow!("--lengths requires MIN and MAX"));
    }
    let result = search_bruteforce(
        algorithm,
        target,
        charset,
        lengths[0],
        lengths[1],
        candidate_budget,
    )?;
    let canonical = hashcrypt_rs::normalize_algorithm(algorithm)?;
    let parsed_target = parse_hashlist(&format!("{canonical}:{target}"), None)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("invalid target"))?;
    let (target_hash, salt_used) =
        if canonical.ends_with("_pass_salt") || canonical.ends_with("_salt_pass") {
            let (salt, digest) = parsed_target
                .target
                .split_once(':')
                .ok_or_else(|| anyhow!("salted target must use salt:digest syntax"))?;
            (digest.to_string(), Some(salt.to_string()))
        } else {
            (parsed_target.target.clone(), None)
        };
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let connection = open_audit(database_path)?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        canonical,
        &target_hash,
        "bruteforce",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        None,
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        salt_used.as_deref(),
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] {}:{} -> {} (candidate #{})",
            item.algorithm,
            target_hash,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] {}:{}", canonical, target_hash);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn execute_search(
    targets: Vec<HashTarget>,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    method: &str,
    encrypt_plaintext: bool,
    rules: &[String],
) -> Result<()> {
    let mut words = read_wordlist(wordlist_path)?;
    if !rules.is_empty() {
        words = hashcrypt_rs::mutations::mutate_candidates(
            words.iter(),
            rules,
            hashcrypt_rs::mutations::MAX_MUTATED_CANDIDATES,
        )?;
    }
    let result = search_hashlist(&targets, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;

    for target in &targets {
        let recovered = result
            .matches
            .iter()
            .any(|item| item.algorithm == target.algorithm && item.target == target.target);
        let salted =
            target.algorithm.ends_with("_pass_salt") || target.algorithm.ends_with("_salt_pass");
        let (target_hash, salt_used) = if salted {
            let (salt, digest) = target
                .target
                .split_once(':')
                .ok_or_else(|| anyhow!("invalid salted hashlist target"))?;
            (digest, Some(salt))
        } else {
            (target.target.as_str(), None)
        };
        db::log_audit(
            &connection,
            &target.algorithm,
            target_hash,
            method,
            recovered,
            result.attempts,
            result.total_candidates,
            result.elapsed_ms as f64 / 1000.0,
            result.rate_hps,
            Some(&wordlist_text),
            result
                .matches
                .iter()
                .find(|item| item.algorithm == target.algorithm && item.target == target.target)
                .map(|item| item.candidate.as_str()),
            passphrase.as_deref(),
            salt_used,
        )?;
    }

    for item in &result.matches {
        let display_target =
            if item.algorithm.ends_with("_pass_salt") || item.algorithm.ends_with("_salt_pass") {
                item.target
                    .split_once(':')
                    .map(|(_, digest)| digest)
                    .unwrap_or(&item.target)
            } else {
                item.target.as_str()
            };
        println!(
            "[recovered] {}:{} -> {} (candidate #{})",
            item.algorithm,
            display_target,
            item.candidate,
            item.candidate_index + 1
        );
    }
    println!(
        "\n{} target(s), {} recovered, {} candidates checked in {:.3}s ({:.1} candidates/s)",
        targets.len(),
        result.matches.len(),
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn execute_bcrypt_search(
    target: &str,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    let words = read_wordlist(wordlist_path)?;
    let result = search_bcrypt_wordlist(target, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        "bcrypt",
        target,
        "bcrypt-dictionary",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        Some(&wordlist_text),
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        None,
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] bcrypt:{} -> {} (candidate #{})",
            target,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] bcrypt:{}", target);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}
fn execute_sha512crypt_search(
    target: &str,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    let words = read_wordlist(wordlist_path)?;
    let result = search_sha512crypt_wordlist(target, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        "sha512crypt",
        target,
        "sha512crypt-dictionary",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        Some(&wordlist_text),
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        None,
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] sha512crypt:{} -> {} (candidate #{})",
            target,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] sha512crypt:{}", target);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn execute_phpass_search(
    target: &str,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    let words = read_wordlist(wordlist_path)?;
    let result = search_phpass_wordlist(target, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        "phpass",
        target,
        "phpass-dictionary",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        Some(&wordlist_text),
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        None,
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] phpass:{} -> {} (candidate #{})",
            target,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] phpass:{}", target);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn execute_lm_search(
    target: &str,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    let words = read_wordlist(wordlist_path)?;
    let result = search_lm_wordlist(target, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        "lm",
        target,
        "lm-dictionary",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        Some(&wordlist_text),
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        None,
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] lm:{} -> {} (candidate #{})",
            target,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] lm:{}", target);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn execute_salted_search(
    algorithm: &str,
    target: &str,
    salt: &str,
    wordlist_path: &Path,
    database_path: Option<&Path>,
    encrypt_plaintext: bool,
) -> Result<()> {
    if salt.is_empty() || salt.len() > 1024 {
        return Err(anyhow!("salt must contain between 1 and 1,024 bytes"));
    }
    let canonical = hashcrypt_rs::normalize_algorithm(algorithm)?;
    if !(canonical.ends_with("_pass_salt") || canonical.ends_with("_salt_pass")) {
        return Err(anyhow!(
            "--salt is only valid with a supported salted format"
        ));
    }
    let words = read_wordlist(wordlist_path)?;
    let result = search_salted_wordlist(canonical, target, salt, &words)?;
    let passphrase = if encrypt_plaintext && !result.matches.is_empty() {
        Some(encryption_passphrase()?)
    } else {
        None
    };
    let wordlist_text = wordlist_path.to_string_lossy().to_string();
    let connection = open_audit(database_path)?;
    db::log_wordlist(
        &connection,
        &wordlist_text,
        words.len(),
        fs::metadata(wordlist_path)?.len(),
    )?;
    let recovered = result.matches.first();
    db::log_audit(
        &connection,
        canonical,
        target,
        "salted-dictionary",
        recovered.is_some(),
        result.attempts,
        result.total_candidates,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps,
        Some(&wordlist_text),
        recovered.map(|item| item.candidate.as_str()),
        passphrase.as_deref(),
        Some(salt),
    )?;
    if let Some(item) = recovered {
        println!(
            "[recovered] {}:{} -> {} (candidate #{})",
            item.algorithm,
            item.target,
            item.candidate,
            item.candidate_index + 1
        );
    } else {
        println!("[not recovered] {}:{}", canonical, target);
    }
    println!(
        "{} candidates checked in {:.3}s ({:.1} candidates/s)",
        result.attempts,
        result.elapsed_ms as f64 / 1000.0,
        result.rate_hps
    );
    Ok(())
}

fn validate_loopback_bind(bind: SocketAddr) -> Result<()> {
    if !bind.ip().is_loopback() {
        return Err(anyhow!(
            "the Rust API currently binds to loopback only; remote authentication is not implemented"
        ));
    }
    Ok(())
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Formats => print_formats(),
        Command::Hash { algo, value } | Command::Gen { algo, value } => {
            println!("{}", digest_hex(&algo, value.as_bytes())?);
        }
        Command::Identify { value } => {
            println!("{}", serde_json::to_string_pretty(&identify_hash(&value))?);
        }
        Command::Crack {
            target,
            algo,
            wordlist,
            brute,
            salt,
            lengths,
            max_candidates,
            rules,
            db: db_path,
            encrypt_plaintext,
        } => {
            if max_candidates == 0 || max_candidates > MAX_CANDIDATE_BUDGET {
                return Err(anyhow!("candidate budget must be between 1 and 10,000,000"));
            }
            if !rules.is_empty() {
                let normalized = hashcrypt_rs::normalize_algorithm(&algo).ok();
                let salted = normalized
                    .map(|name| name.ends_with("_pass_salt") || name.ends_with("_salt_pass"))
                    .unwrap_or(false);
                let adaptive = [
                    "bcrypt",
                    "md5crypt",
                    "sha256crypt",
                    "sha512crypt",
                    "phpass",
                    "lm",
                ]
                .iter()
                .any(|name| algo.eq_ignore_ascii_case(name));
                let encoded = normalized
                    .map(|name| hashcrypt_rs::ENCODED_FORMATS.contains(&name))
                    .unwrap_or(false);
                if brute.is_some() || salted || adaptive || encoded {
                    return Err(anyhow!(
                        "--rules is supported only for digest dictionary and hashlist searches"
                    ));
                }
            }
            if algo.eq_ignore_ascii_case("bcrypt") && brute.is_none() {
                if brute.is_some() {
                    return Err(anyhow!(
                        "bcrypt currently supports bounded dictionary search only"
                    ));
                }
                if salt.is_some() {
                    return Err(anyhow!("--salt is not valid for bcrypt"));
                }
                let wordlist = wordlist.ok_or_else(|| anyhow!("bcrypt requires --wordlist"))?;
                execute_bcrypt_search(&target, &wordlist, db_path.as_deref(), encrypt_plaintext)?;
            } else if algo.eq_ignore_ascii_case("sha512crypt") && brute.is_none() {
                if brute.is_some() {
                    return Err(anyhow!(
                        "sha512crypt currently supports bounded dictionary search only"
                    ));
                }
                if salt.is_some() {
                    return Err(anyhow!("--salt is not valid for sha512crypt"));
                }
                let wordlist =
                    wordlist.ok_or_else(|| anyhow!("sha512crypt requires --wordlist"))?;
                execute_sha512crypt_search(
                    &target,
                    &wordlist,
                    db_path.as_deref(),
                    encrypt_plaintext,
                )?;
            } else if algo.eq_ignore_ascii_case("phpass") && brute.is_none() {
                if brute.is_some() {
                    return Err(anyhow!(
                        "phpass currently supports bounded dictionary search only"
                    ));
                }
                if salt.is_some() {
                    return Err(anyhow!("--salt is not valid for phpass"));
                }
                let wordlist = wordlist.ok_or_else(|| anyhow!("phpass requires --wordlist"))?;
                execute_phpass_search(&target, &wordlist, db_path.as_deref(), encrypt_plaintext)?;
            } else if algo.eq_ignore_ascii_case("lm") && brute.is_none() {
                if brute.is_some() {
                    return Err(anyhow!(
                        "LM currently supports bounded dictionary search only"
                    ));
                }
                if salt.is_some() {
                    return Err(anyhow!("--salt is not valid for LM"));
                }
                let wordlist = wordlist.ok_or_else(|| anyhow!("LM requires --wordlist"))?;
                execute_lm_search(&target, &wordlist, db_path.as_deref(), encrypt_plaintext)?;
            } else if let Some(charset) = brute {
                let normalized = hashcrypt_rs::normalize_algorithm(&algo)?;
                let salted_format =
                    normalized.ends_with("_pass_salt") || normalized.ends_with("_salt_pass");
                let target_for_search = match (salted_format, salt.as_deref()) {
                    (true, Some(salt_value)) => format!("{salt_value}:{target}"),
                    (true, None) => {
                        return Err(anyhow!("--salt is required for this salted format"))
                    }
                    (false, Some(_)) => {
                        return Err(anyhow!("--salt is only valid for supported salted formats"))
                    }
                    (false, None) => target.clone(),
                };
                execute_bruteforce(
                    normalized,
                    &target_for_search,
                    &charset,
                    &lengths,
                    max_candidates,
                    db_path.as_deref(),
                    encrypt_plaintext,
                )?;
            } else if let Some(wordlist) = wordlist {
                let normalized = hashcrypt_rs::normalize_algorithm(&algo)?;
                let salted_format =
                    normalized.ends_with("_pass_salt") || normalized.ends_with("_salt_pass");
                match (salted_format, salt.as_deref()) {
                    (true, Some(salt_value)) => execute_salted_search(
                        normalized,
                        &target,
                        salt_value,
                        &wordlist,
                        db_path.as_deref(),
                        encrypt_plaintext,
                    )?,
                    (true, None) => {
                        return Err(anyhow!("--salt is required for this salted format"))
                    }
                    (false, Some(_)) => {
                        return Err(anyhow!("--salt is only valid for supported salted formats"))
                    }
                    (false, None) => {
                        let targets = parse_hashlist(&format!("{normalized}:{target}"), None)?;
                        execute_search(
                            targets,
                            &wordlist,
                            db_path.as_deref(),
                            if rules.is_empty() {
                                "dictionary"
                            } else {
                                "dictionary-mutation"
                            },
                            encrypt_plaintext,
                            &rules,
                        )?;
                    }
                }
            } else {
                return Err(anyhow!("provide --wordlist or --brute"));
            }
        }
        Command::Hashlist {
            file,
            wordlist,
            algo,
            db: db_path,
            encrypt_plaintext,
            rules,
        } => {
            if fs::metadata(&file)?.len() > 10 * 1024 * 1024 {
                return Err(anyhow!("hashlist exceeds the 10 MiB size limit"));
            }
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("could not read hashlist: {}", file.display()))?;
            let targets = parse_hashlist(&raw, algo.as_deref())?;
            if !rules.is_empty()
                && targets.iter().any(|target| {
                    target.algorithm.ends_with("_pass_salt")
                        || target.algorithm.ends_with("_salt_pass")
                        || hashcrypt_rs::ADAPTIVE_FORMATS.contains(&target.algorithm.as_str())
                        || hashcrypt_rs::ENCODED_FORMATS.contains(&target.algorithm.as_str())
                })
            {
                return Err(anyhow!(
                    "--rules is not supported with salted, adaptive, or encoded hashlist targets"
                ));
            }
            execute_search(
                targets,
                &wordlist,
                db_path.as_deref(),
                if rules.is_empty() {
                    "hashlist"
                } else {
                    "hashlist-mutation"
                },
                encrypt_plaintext,
                &rules,
            )?;
        }
        Command::History {
            limit,
            db: db_path,
            decrypt_plaintext,
        } => {
            let connection = open_audit(db_path.as_deref())?;
            if decrypt_plaintext {
                let passphrase = encryption_passphrase()?;
                let rows = db::history_decrypted(&connection, Some(limit), &passphrase)?;
                print_history(&rows, true);
            } else {
                print_history(&db::history(&connection, Some(limit))?, false);
            }
        }
        Command::Stats { db: db_path } => {
            let connection = open_audit(db_path.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&db::stats(&connection)?)?
            );
        }
        Command::ClearHistory { db: db_path } => {
            let connection = open_audit(db_path.as_deref())?;
            let (sessions, wordlists) = db::clear_history(&connection)?;
            println!("Deleted {sessions} audit session(s) and {wordlists} wordlist record(s).");
        }
        Command::Export {
            format,
            output,
            limit,
            db: db_path,
            include_plaintext,
            decrypt_plaintext,
            algo,
            status,
            query,
            from_date,
            to_date,
        } => {
            let connection = open_audit(db_path.as_deref())?;
            let normalized_algo = algo
                .as_deref()
                .map(hashcrypt_rs::normalize_algorithm)
                .transpose()?;
            let filters = db::HistoryFilters {
                algorithm: normalized_algo,
                status: Some(status.as_str()),
                query: query.as_deref(),
                date_from: from_date.as_deref(),
                date_to: to_date.as_deref(),
                offset: 0,
            };
            let rows = if decrypt_plaintext {
                let passphrase = encryption_passphrase()?;
                db::history_decrypted_filtered(&connection, limit, filters, &passphrase)?
            } else {
                db::history_filtered(&connection, limit, filters)?
            };
            export_history(
                &rows,
                format,
                output.as_deref(),
                include_plaintext || decrypt_plaintext,
            )?;
        }
        Command::Serve { bind } => {
            if let Ok(token) = env::var("HASHCRYPT_API_TOKEN") {
                if token.len() < 32 {
                    return Err(anyhow!(
                        "HASHCRYPT_API_TOKEN must contain at least 32 bytes when configured"
                    ));
                }
            }
            validate_loopback_bind(bind)?;
            let listener = tokio::net::TcpListener::bind(bind).await?;
            println!("HashCrypt Rust API listening at http://{bind}");
            axum::serve(listener, server::router()).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn audit_exports_redact_existing_plaintext_by_default() {
        let directory = tempfile::tempdir().unwrap();
        let db_path = directory.path().join("python-audit.db");
        let connection = db::open(Some(&db_path)).unwrap();
        connection
            .execute(
                r#"INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                rate_hps, workers, engine, wordlist, salt_used, user_note)
               VALUES ('2026-12-01 00:00:00 UTC', 'md5',
                       '5f4dcc3b5aa765d61d8327deb882cf99', 'dictionary', 1,
                       'sensitive-from-python', NULL, 4, 4, 0.1, 40.0,
                       1, 'sequential', NULL, NULL, '=1+1')"#,
                [],
            )
            .unwrap();
        let rows = db::history(&connection, Some(10)).unwrap();

        let redacted_path = directory.path().join("redacted.json");
        export_history(&rows, ExportFormat::Json, Some(&redacted_path), false).unwrap();
        let redacted = fs::read_to_string(&redacted_path).unwrap();
        assert!(!redacted.contains("sensitive-from-python"));
        assert!(redacted.contains(r#""plaintext": null"#));

        let opted_in_path = directory.path().join("opted-in.json");
        export_history(&rows, ExportFormat::Json, Some(&opted_in_path), true).unwrap();
        let opted_in = fs::read_to_string(&opted_in_path).unwrap();
        assert!(opted_in.contains("sensitive-from-python"));

        let csv_path = directory.path().join("safe.csv");
        export_history(&rows, ExportFormat::Csv, Some(&csv_path), false).unwrap();
        let csv = fs::read_to_string(&csv_path).unwrap();
        assert!(!csv.contains("sensitive-from-python"));
        assert!(csv.contains("'=1+1"));
    }

    #[test]
    fn csv_formula_safety_handles_leading_whitespace() {
        assert_eq!(formula_safe("  =1+1"), "'  =1+1");
        assert_eq!(formula_safe("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(formula_safe("ordinary text"), "ordinary text");
    }

    #[test]
    fn rust_api_bind_rejects_every_non_loopback_interface() {
        for address in ["0.0.0.0:5001", "192.168.1.20:5001", "[::]:5001"] {
            let bind: SocketAddr = address.parse().unwrap();
            assert!(validate_loopback_bind(bind).is_err(), "accepted {address}");
        }
        for address in ["127.0.0.1:5001", "[::1]:5001"] {
            let bind: SocketAddr = address.parse().unwrap();
            assert!(validate_loopback_bind(bind).is_ok(), "rejected {address}");
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    if let Err(error) = run().await {
        eprintln!("hashcrypt-rs: {error:#}");
        std::process::exit(2);
    }
    Ok(())
}
