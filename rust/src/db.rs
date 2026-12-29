use crate::utc_time;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS crack_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    hash_algo TEXT NOT NULL,
    target_hash TEXT NOT NULL,
    method TEXT NOT NULL,
    found INTEGER NOT NULL,
    plaintext TEXT,
    plaintext_encrypted BLOB,
    attempts INTEGER NOT NULL,
    total_candidates INTEGER NOT NULL,
    elapsed_sec REAL NOT NULL,
    rate_hps REAL NOT NULL,
    workers INTEGER NOT NULL,
    engine TEXT NOT NULL,
    wordlist TEXT,
    salt_used TEXT,
    user_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_target ON crack_sessions(target_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_ts ON crack_sessions(ts_utc);
CREATE INDEX IF NOT EXISTS idx_sessions_algo_found_ts
    ON crack_sessions(hash_algo, found, ts_utc);
CREATE TABLE IF NOT EXISTS wordlist_stats (
    path TEXT PRIMARY KEY,
    entries INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    last_used TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS async_jobs (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    target TEXT NOT NULL,
    total_candidates INTEGER NOT NULL,
    next_index INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    matched INTEGER NOT NULL DEFAULT 0,
    checkpoint_json TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_async_jobs_updated ON async_jobs(updated_at DESC);
CREATE TABLE IF NOT EXISTS async_job_audit_events (
    job_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Serialize)]
pub struct JobHistoryRow {
    pub id: String,
    pub status: String,
    pub algorithm: String,
    pub target: String,
    pub total_candidates: i64,
    pub next_index: i64,
    pub attempts: i64,
    pub matched: bool,
    pub checkpoint_json: String,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[allow(clippy::too_many_arguments)]
pub fn save_job_snapshot(
    connection: &Connection,
    id: &str,
    status: &str,
    algorithm: &str,
    target: &str,
    total_candidates: usize,
    next_index: usize,
    attempts: usize,
    matched: bool,
    checkpoint_json: &str,
    error: Option<&str>,
) -> Result<()> {
    let now = utc_time::now_utc_sql();
    connection.execute(
        r#"INSERT INTO async_jobs
           (id, status, algorithm, target, total_candidates, next_index, attempts,
            matched, checkpoint_json, error, created_at, updated_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
           ON CONFLICT(id) DO UPDATE SET status=excluded.status,
             next_index=excluded.next_index, attempts=excluded.attempts,
             matched=excluded.matched, checkpoint_json=excluded.checkpoint_json,
             error=excluded.error, updated_at=excluded.updated_at"#,
        params![
            id,
            status,
            algorithm,
            target,
            total_candidates as i64,
            next_index as i64,
            attempts as i64,
            if matched { 1 } else { 0 },
            checkpoint_json,
            error,
            now
        ],
    )?;
    // Keep durable job history bounded, matching the in-memory service cap.
    connection.execute(
        "DELETE FROM async_jobs WHERE id NOT IN (
            SELECT id FROM async_jobs ORDER BY updated_at DESC, id DESC LIMIT 1000
        )",
        [],
    )?;
    connection.execute(
        "DELETE FROM async_job_audit_events WHERE job_id NOT IN (SELECT id FROM async_jobs)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn save_job_snapshot_with_audit(
    connection: &Connection,
    id: &str,
    status: &str,
    algorithm: &str,
    target: &str,
    total_candidates: usize,
    next_index: usize,
    attempts: usize,
    matched: bool,
    checkpoint_json: &str,
    error: Option<&str>,
    elapsed_sec: f64,
) -> Result<()> {
    save_job_snapshot_with_audit_and_salt(
        connection,
        id,
        status,
        algorithm,
        target,
        total_candidates,
        next_index,
        attempts,
        matched,
        checkpoint_json,
        error,
        elapsed_sec,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_job_snapshot_with_audit_and_salt(
    connection: &Connection,
    id: &str,
    status: &str,
    algorithm: &str,
    target: &str,
    total_candidates: usize,
    next_index: usize,
    attempts: usize,
    matched: bool,
    checkpoint_json: &str,
    error: Option<&str>,
    elapsed_sec: f64,
    salt_used: Option<&str>,
) -> Result<()> {
    let transaction = connection.unchecked_transaction()?;
    save_job_snapshot(
        &transaction,
        id,
        status,
        algorithm,
        target,
        total_candidates,
        next_index,
        attempts,
        matched,
        checkpoint_json,
        error,
    )?;

    if matches!(status, "completed" | "cancelled" | "failed") {
        // The event key and audit row are committed atomically with the final
        // snapshot. Repeated terminal writes cannot duplicate audit history.
        let now = utc_time::now_utc_sql();
        let inserted = transaction.execute(
            "INSERT OR IGNORE INTO async_job_audit_events(job_id, created_at) VALUES (?1, ?2)",
            params![id, now],
        )?;
        if inserted == 1 {
            let found = status == "completed" && matched;
            let rate = if elapsed_sec > 0.0 {
                attempts as f64 / elapsed_sec
            } else {
                0.0
            };
            transaction.execute(
                r#"INSERT INTO crack_sessions
                   (ts_utc, hash_algo, target_hash, method, found, plaintext,
                    plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                    rate_hps, workers, engine, wordlist, salt_used, user_note)
                   VALUES (?1, ?2, ?3, 'async-job', ?4, NULL, NULL, ?5, ?6,
                           ?7, ?8, 1, 'rust-async', NULL, ?9, ?10)"#,
                params![
                    now,
                    algorithm,
                    target,
                    if found { 1 } else { 0 },
                    attempts as i64,
                    total_candidates as i64,
                    elapsed_sec.max(0.0),
                    rate,
                    salt_used,
                    error,
                ],
            )?;
        }
    }
    transaction.commit()?;
    Ok(())
}

pub fn get_job_history(connection: &Connection, id: &str) -> Result<Option<JobHistoryRow>> {
    connection
        .query_row(
            r#"SELECT id, status, algorithm, target, total_candidates, next_index,
                  attempts, matched, checkpoint_json, error, created_at, updated_at
           FROM async_jobs WHERE id=?1"#,
            params![id],
            |row| {
                Ok(JobHistoryRow {
                    id: row.get(0)?,
                    status: row.get(1)?,
                    algorithm: row.get(2)?,
                    target: row.get(3)?,
                    total_candidates: row.get(4)?,
                    next_index: row.get(5)?,
                    attempts: row.get(6)?,
                    matched: row.get::<_, i64>(7)? != 0,
                    checkpoint_json: row.get(8)?,
                    error: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
}

pub fn list_job_history(connection: &Connection, limit: usize) -> Result<Vec<JobHistoryRow>> {
    let mut statement = connection.prepare(
        r#"SELECT id, status, algorithm, target, total_candidates, next_index,
                  attempts, matched, checkpoint_json, error, created_at, updated_at
           FROM async_jobs ORDER BY updated_at DESC, id DESC LIMIT ?1"#,
    )?;
    let rows = statement.query_map(params![limit.min(1000) as i64], |row| {
        Ok(JobHistoryRow {
            id: row.get(0)?,
            status: row.get(1)?,
            algorithm: row.get(2)?,
            target: row.get(3)?,
            total_candidates: row.get(4)?,
            next_index: row.get(5)?,
            attempts: row.get(6)?,
            matched: row.get::<_, i64>(7)? != 0,
            checkpoint_json: row.get(8)?,
            error: row.get(9)?,
            created_at: row.get(10)?,
            updated_at: row.get(11)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Remove a durable job snapshot and its terminal-write idempotency key.
/// Audit-history rows in crack_sessions are deliberately retained.
pub fn discard_job_checkpoint(connection: &Connection, id: &str) -> Result<bool> {
    let transaction = connection.unchecked_transaction()?;
    let deleted = transaction.execute("DELETE FROM async_jobs WHERE id=?1", params![id])?;
    transaction.execute(
        "DELETE FROM async_job_audit_events WHERE job_id=?1",
        params![id],
    )?;
    transaction.commit()?;
    Ok(deleted > 0)
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts_utc: String,
    pub hash_algo: String,
    pub target_hash: String,
    pub method: String,
    pub found: bool,
    pub plaintext: Option<String>,
    pub plaintext_encrypted: bool,
    pub attempts: i64,
    pub total_candidates: i64,
    pub elapsed_sec: f64,
    pub rate_hps: f64,
    pub workers: i64,
    pub engine: String,
    pub wordlist: Option<String>,
    pub salt_used: Option<String>,
    pub user_note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditStats {
    pub sessions: i64,
    pub recovered: i64,
    pub attempts: i64,
    pub average_elapsed: f64,
    pub best_rate: f64,
    pub wordlists_tracked: i64,
}

/// Resolve the same per-user application-data directory as the Python backend.
/// Audit databases may use the legacy checkout path below, but dashboard uploads,
/// checkpoints, and other mutable application data always live in this directory.
pub fn default_data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("HASHCRYPT_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(target_os = "windows") {
        if let Some(dir) = env::var_os("LOCALAPPDATA").or_else(|| env::var_os("APPDATA")) {
            return PathBuf::from(dir).join("HashCrypt");
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support/HashCrypt");
        }
    }
    if let Some(dir) = env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(dir).join("hashcrypt");
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/hashcrypt")
}

fn legacy_checkout_db_path(manifest_dir: &Path) -> Option<PathBuf> {
    let repository_root = manifest_dir.parent()?;
    let candidate = repository_root.join("data").join("audit_log.db");
    candidate.is_file().then_some(candidate)
}

pub fn default_db_path() -> PathBuf {
    if let Some(dir) = env::var_os("HASHCRYPT_DATA_DIR") {
        return PathBuf::from(dir).join("audit_log.db");
    }
    if let Some(legacy) = legacy_checkout_db_path(Path::new(env!("CARGO_MANIFEST_DIR"))) {
        return legacy;
    }
    default_data_dir().join("audit_log.db")
}

pub fn open(path: Option<&Path>) -> Result<Connection> {
    let path = path.map(Path::to_path_buf).unwrap_or_else(default_db_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create database directory {}", parent.display()))?;
    }
    let connection = Connection::open(&path)
        .with_context(|| format!("could not open audit database {}", path.display()))?;
    // Audit databases contain hashes, job targets, and checkpoint metadata.
    // Match Python's POSIX protection before SQLite creates WAL/SHM sidecars.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!(
                "could not restrict audit database permissions for {}",
                path.display()
            )
        })?;
    }
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.execute_batch(SCHEMA)?;
    // Upgrade databases created by an earlier job-snapshot schema revision.
    let has_matched_column = {
        let mut statement = connection.prepare("PRAGMA table_info(async_jobs)")?;
        let names = statement.query_map([], |row| row.get::<_, String>(1))?;
        names
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|name| name == "matched")
    };
    if !has_matched_column {
        connection.execute(
            "ALTER TABLE async_jobs ADD COLUMN matched INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    // Upgrade legacy Python audit databases created before encrypted plaintext support.
    let has_encrypted_column = {
        let mut statement = connection.prepare("PRAGMA table_info(crack_sessions)")?;
        let names = statement.query_map([], |row| row.get::<_, String>(1))?;
        names
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .any(|name| name == "plaintext_encrypted")
    };
    if !has_encrypted_column {
        connection.execute(
            "ALTER TABLE crack_sessions ADD COLUMN plaintext_encrypted BLOB",
            [],
        )?;
    }
    Ok(connection)
}

pub fn log_wordlist(connection: &Connection, path: &str, entries: usize, bytes: u64) -> Result<()> {
    let now = utc_time::now_utc_sql();
    connection.execute(
        r#"INSERT INTO wordlist_stats(path, entries, bytes, last_used)
           VALUES (?1, ?2, ?3, ?4)
           ON CONFLICT(path) DO UPDATE SET entries=excluded.entries,
           bytes=excluded.bytes, last_used=excluded.last_used"#,
        params![path, entries as i64, bytes as i64, now],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn log_audit(
    connection: &Connection,
    algorithm: &str,
    target: &str,
    method: &str,
    found: bool,
    attempts: usize,
    total_candidates: usize,
    elapsed_sec: f64,
    rate_hps: f64,
    wordlist: Option<&str>,
    plaintext: Option<&str>,
    encryption_passphrase: Option<&str>,
    salt_used: Option<&str>,
) -> Result<()> {
    let now = utc_time::now_utc_sql();
    // Rust never stores cleartext. When explicitly requested, it writes the
    // same HCPT v1 AES-GCM envelope as the Python backend.
    let encrypted_plaintext = match (plaintext, encryption_passphrase) {
        (Some(value), Some(passphrase)) => Some(hashcrypt_rs::crypto::encrypt_plaintext(
            value, passphrase, algorithm, target,
        )?),
        _ => None,
    };
    connection.execute(
        r#"INSERT INTO crack_sessions
           (ts_utc, hash_algo, target_hash, method, found, plaintext,
            plaintext_encrypted, attempts, total_candidates, elapsed_sec,
            rate_hps, workers, engine, wordlist, salt_used, user_note)
           VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, 1, 'sequential', ?11, ?12, NULL)"#,
        params![
            now, algorithm, target, method, if found { 1 } else { 0 },
            encrypted_plaintext, attempts as i64, total_candidates as i64,
            elapsed_sec, rate_hps, wordlist, salt_used,
        ],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryFilters<'a> {
    pub algorithm: Option<&'a str>,
    pub status: Option<&'a str>,
    pub query: Option<&'a str>,
    pub date_from: Option<&'a str>,
    pub date_to: Option<&'a str>,
    pub offset: usize,
}

fn read_history_rows(
    connection: &Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> Result<Vec<AuditRow>> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map(parameters, |row| {
        Ok(AuditRow {
            id: row.get(0)?,
            ts_utc: row.get(1)?,
            hash_algo: row.get(2)?,
            target_hash: row.get(3)?,
            method: row.get(4)?,
            found: row.get::<_, i64>(5)? != 0,
            plaintext: row.get(6)?,
            plaintext_encrypted: row.get::<_, i64>(7)? != 0,
            attempts: row.get(8)?,
            total_candidates: row.get(9)?,
            elapsed_sec: row.get(10)?,
            rate_hps: row.get(11)?,
            workers: row.get(12)?,
            engine: row.get(13)?,
            wordlist: row.get(14)?,
            salt_used: row.get(15)?,
            user_note: row.get(16)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn history_filtered(
    connection: &Connection,
    limit: Option<usize>,
    filters: HistoryFilters<'_>,
) -> Result<Vec<AuditRow>> {
    if let Some(value) = filters.status {
        if !matches!(value, "all" | "recovered" | "failed") {
            return Err(anyhow::anyhow!("status must be all, recovered, or failed"));
        }
    }
    if let Some(value) = filters.date_from {
        utc_time::parse_ymd_to_days(value)
            .map_err(|_| anyhow::anyhow!("from-date must use YYYY-MM-DD"))?;
    }
    let exclusive_to = if let Some(value) = filters.date_to {
        let next = utc_time::next_ymd(value)
            .map_err(|_| anyhow::anyhow!("to-date must use YYYY-MM-DD"))?;
        Some(next)
    } else {
        None
    };
    if let (Some(from), Some(to)) = (filters.date_from, filters.date_to) {
        if from > to {
            return Err(anyhow::anyhow!("from-date must not be later than to-date"));
        }
    }
    if let Some(value) = limit {
        if value == 0 || value > i64::MAX as usize {
            return Err(anyhow::anyhow!("history limit must be a positive integer"));
        }
    }

    let sql = r#"SELECT id, ts_utc, hash_algo, target_hash, method, found,
                        plaintext, (plaintext_encrypted IS NOT NULL),
                        attempts, total_candidates, elapsed_sec, rate_hps,
                        workers, engine, wordlist, salt_used, user_note
                 FROM crack_sessions
                 WHERE (?1 IS NULL OR hash_algo = ?1)
                   AND (?2 IS NULL OR ?2 = 'all'
                        OR (?2 = 'recovered' AND found = 1)
                        OR (?2 = 'failed' AND found = 0))
                   AND (?3 IS NULL OR instr(lower(target_hash), lower(?3)) > 0)
                   AND (?4 IS NULL OR ts_utc >= (?4 || ' 00:00:00 UTC'))
                   AND (?5 IS NULL OR ts_utc < (?5 || ' 00:00:00 UTC'))
                 ORDER BY id DESC LIMIT COALESCE(?6, -1) OFFSET ?7"#;
    read_history_rows(
        connection,
        sql,
        params![
            filters.algorithm,
            filters.status,
            filters.query,
            filters.date_from,
            exclusive_to,
            limit.map(|value| value as i64),
            filters.offset as i64,
        ],
    )
}

pub fn history(connection: &Connection, limit: Option<usize>) -> Result<Vec<AuditRow>> {
    history_filtered(connection, limit, HistoryFilters::default())
}

pub fn history_decrypted(
    connection: &Connection,
    limit: Option<usize>,
    passphrase: &str,
) -> Result<Vec<AuditRow>> {
    history_decrypted_filtered(connection, limit, HistoryFilters::default(), passphrase)
}

pub fn history_decrypted_filtered(
    connection: &Connection,
    limit: Option<usize>,
    filters: HistoryFilters<'_>,
    passphrase: &str,
) -> Result<Vec<AuditRow>> {
    hashcrypt_rs::crypto::validate_passphrase(passphrase)?;
    let mut rows = history_filtered(connection, limit, filters)?;
    for row in &mut rows {
        let envelope: Option<Vec<u8>> = connection.query_row(
            "SELECT plaintext_encrypted FROM crack_sessions WHERE id=?1",
            params![row.id],
            |record| record.get(0),
        )?;
        if let Some(envelope) = envelope {
            row.plaintext = Some(hashcrypt_rs::crypto::decrypt_plaintext(
                &envelope,
                passphrase,
                &row.hash_algo,
                &row.target_hash,
            )?);
            row.plaintext_encrypted = true;
        }
    }
    Ok(rows)
}

/// Verify a passphrase against the newest encrypted audit value, if one exists.
pub fn verify_encryption_passphrase(connection: &Connection, passphrase: &str) -> Result<()> {
    hashcrypt_rs::crypto::validate_passphrase(passphrase)?;
    let encrypted: Option<(String, String, Vec<u8>)> = connection
        .query_row(
            "SELECT hash_algo, target_hash, plaintext_encrypted FROM crack_sessions
         WHERE plaintext_encrypted IS NOT NULL ORDER BY id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((algorithm, target, envelope)) = encrypted {
        hashcrypt_rs::crypto::decrypt_plaintext(&envelope, passphrase, &algorithm, &target)?;
    }
    Ok(())
}

pub fn clear_history(connection: &Connection) -> Result<(usize, usize)> {
    let transaction = connection.unchecked_transaction()?;
    let sessions = transaction.execute("DELETE FROM crack_sessions", [])?;
    let wordlists = transaction.execute("DELETE FROM wordlist_stats", [])?;
    transaction.commit()?;
    Ok((sessions, wordlists))
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportAlgorithm {
    pub algorithm: String,
    pub passes: i64,
    pub recovered: i64,
    pub failed: i64,
    pub attempts: i64,
    pub average_elapsed: f64,
    pub average_rate: f64,
    pub peak_rate: f64,
    pub success_rate: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportDay {
    pub day: String,
    pub passes: i64,
    pub recovered: i64,
    pub failed: i64,
    pub attempts: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub days: usize,
    pub from: String,
    pub to: String,
    pub algorithms: Vec<ReportAlgorithm>,
    pub daily: Vec<ReportDay>,
}

pub fn reports(connection: &Connection, days: usize) -> Result<AuditReport> {
    if !matches!(days, 7 | 30 | 90) {
        anyhow::bail!("report period must be 7, 30, or 90 days");
    }
    let today_days = utc_time::today_utc_days();
    let start_days = today_days - (days as i64 - 1);
    let mut statement = connection.prepare(
        "SELECT hash_algo, COUNT(*), COALESCE(SUM(found),0), COALESCE(SUM(attempts),0),
                COALESCE(AVG(elapsed_sec),0), COALESCE(AVG(rate_hps),0), COALESCE(MAX(rate_hps),0)
         FROM crack_sessions GROUP BY hash_algo ORDER BY COUNT(*) DESC, hash_algo ASC",
    )?;
    let rows = statement.query_map([], |row| {
        let algorithm: String = row.get(0)?;
        let passes: i64 = row.get(1)?;
        let recovered: i64 = row.get(2)?;
        Ok(ReportAlgorithm {
            algorithm,
            passes,
            recovered,
            failed: (passes - recovered).max(0),
            attempts: row.get(3)?,
            average_elapsed: (row.get::<_, f64>(4)? * 1000.0).round() / 1000.0,
            average_rate: (row.get::<_, f64>(5)? * 100.0).round() / 100.0,
            peak_rate: row.get(6)?,
            success_rate: if passes > 0 {
                (recovered as f64 / passes as f64 * 100.0 * 10.0).round() / 10.0
            } else {
                0.0
            },
        })
    })?;
    let algorithms = rows.collect::<rusqlite::Result<Vec<_>>>()?;

    let start_text = utc_time::format_days_ymd(start_days);
    let end_text = utc_time::format_days_ymd(today_days);
    let next_day_text = utc_time::format_days_ymd(today_days + 1);
    let mut daily_statement = connection.prepare(
        "SELECT substr(ts_utc,1,10), COUNT(*), COALESCE(SUM(found),0), COALESCE(SUM(attempts),0)
         FROM crack_sessions WHERE ts_utc >= ?1 AND ts_utc < ?2
         GROUP BY substr(ts_utc,1,10) ORDER BY substr(ts_utc,1,10) ASC",
    )?;
    let daily_rows = daily_statement
        .query_map(
            params![
                format!("{start_text} 00:00:00 UTC"),
                format!("{next_day_text} 00:00:00 UTC"),
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let daily_by_date: std::collections::HashMap<String, (i64, i64, i64)> = daily_rows
        .into_iter()
        .map(|(day, passes, recovered, attempts)| (day, (passes, recovered, attempts)))
        .collect();
    let daily = (0..days)
        .map(|offset| {
            let day = utc_time::format_days_ymd(start_days + offset as i64);
            let (passes, recovered, attempts) =
                daily_by_date.get(&day).copied().unwrap_or((0, 0, 0));
            ReportDay {
                day,
                passes,
                recovered,
                failed: (passes - recovered).max(0),
                attempts,
            }
        })
        .collect();
    Ok(AuditReport {
        days,
        from: start_text,
        to: end_text,
        algorithms,
        daily,
    })
}

pub fn stats(connection: &Connection) -> Result<AuditStats> {
    let (sessions, recovered, attempts, average_elapsed, best_rate): (i64, i64, i64, f64, f64) =
        connection.query_row(
            r#"SELECT COUNT(*), COALESCE(SUM(found), 0),
                      COALESCE(SUM(attempts), 0), COALESCE(AVG(elapsed_sec), 0),
                      COALESCE(MAX(rate_hps), 0) FROM crack_sessions"#,
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    let wordlists_tracked: i64 =
        connection.query_row("SELECT COUNT(*) FROM wordlist_stats", [], |row| row.get(0))?;
    Ok(AuditStats {
        sessions,
        recovered,
        attempts,
        average_elapsed,
        best_rate,
        wordlists_tracked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn reports_return_algorithm_aggregates_and_gap_filled_daily_trend() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("reports.db"))).unwrap();
        log_audit(
            &connection,
            "md5",
            "5d41402abc4b2a76b9719d911017c592",
            "dictionary",
            true,
            3,
            5,
            0.5,
            6.0,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        log_audit(
            &connection,
            "sha256",
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "dictionary",
            false,
            5,
            5,
            1.0,
            5.0,
            None,
            None,
            None,
            None,
        )
        .unwrap();

        let report = reports(&connection, 7).unwrap();
        assert_eq!(report.days, 7);
        assert_eq!(report.daily.len(), 7);
        assert_eq!(report.algorithms.len(), 2);
        let md5 = report
            .algorithms
            .iter()
            .find(|row| row.algorithm == "md5")
            .unwrap();
        assert_eq!(md5.passes, 1);
        assert_eq!(md5.recovered, 1);
        assert_eq!(md5.failed, 0);
        assert_eq!(md5.success_rate, 100.0);
        let sha256 = report
            .algorithms
            .iter()
            .find(|row| row.algorithm == "sha256")
            .unwrap();
        assert_eq!(sha256.failed, 1);
        assert_eq!(sha256.success_rate, 0.0);
        assert!(report
            .daily
            .iter()
            .all(|row| row.passes >= 0 && row.failed >= 0));
        assert!(reports(&connection, 14).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn audit_database_file_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().unwrap();
        let path = directory.path().join("private-audit.db");
        let connection = open(Some(&path)).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(connection);
    }

    #[test]
    fn async_job_schema_migrates_older_snapshot_tables() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("old-jobs.db");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                r#"CREATE TABLE async_jobs (
                id TEXT PRIMARY KEY, status TEXT NOT NULL, algorithm TEXT NOT NULL,
                target TEXT NOT NULL, total_candidates INTEGER NOT NULL,
                next_index INTEGER NOT NULL, attempts INTEGER NOT NULL,
                checkpoint_json TEXT NOT NULL, error TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            )"#,
            )
            .unwrap();
        drop(connection);
        let migrated = open(Some(&path)).unwrap();
        let columns = {
            let mut statement = migrated.prepare("PRAGMA table_info(async_jobs)").unwrap();
            statement
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(columns.iter().any(|name| name == "matched"));
        let audit_table: bool = migrated.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='async_job_audit_events')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(audit_table);
    }

    #[test]
    fn async_job_snapshots_are_upserted_without_candidate_plaintext() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("jobs.db"))).unwrap();
        let checkpoint = r#"{"version":1,"candidate_fingerprint":"abc"}"#;
        save_job_snapshot(
            &connection,
            "hc-test",
            "running",
            "sha256",
            "target",
            3,
            1,
            1,
            false,
            checkpoint,
            None,
        )
        .unwrap();
        save_job_snapshot(
            &connection,
            "hc-test",
            "paused",
            "sha256",
            "target",
            3,
            2,
            2,
            false,
            checkpoint,
            Some("paused by test"),
        )
        .unwrap();
        let rows = list_job_history(&connection, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "paused");
        assert_eq!(rows[0].next_index, 2);
        assert_eq!(rows[0].checkpoint_json, checkpoint);
        assert!(!rows[0].checkpoint_json.contains("\"candidate\":"));
    }

    #[test]
    fn interrupted_job_checkpoint_survives_database_reopen() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("restart-recovery.db");
        let checkpoint = r#"{"version":1,"algorithm":"sha256","next_index":2,"attempts":2,"candidate_fingerprint":"stable-list-fingerprint"}"#;

        {
            let connection = open(Some(&path)).unwrap();
            save_job_snapshot(
                &connection,
                "hc-restart-recovery",
                "running",
                "sha256",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                5,
                2,
                2,
                false,
                checkpoint,
                None,
            )
            .unwrap();
        }

        // Reopening the same on-disk database simulates a fresh server process.
        let reopened = open(Some(&path)).unwrap();
        let row = get_job_history(&reopened, "hc-restart-recovery")
            .unwrap()
            .expect("durable interrupted job snapshot");
        assert_eq!(row.status, "running");
        assert_eq!(row.next_index, 2);
        assert_eq!(row.attempts, 2);
        assert_eq!(row.total_candidates, 5);
        assert_eq!(row.checkpoint_json, checkpoint);

        let parsed: serde_json::Value = serde_json::from_str(&row.checkpoint_json).unwrap();
        assert_eq!(parsed["next_index"], 2);
        assert_eq!(parsed["candidate_fingerprint"], "stable-list-fingerprint");
        assert!(!row.checkpoint_json.contains("candidate_plaintext"));
    }

    #[test]
    fn non_terminal_job_snapshots_do_not_create_audit_rows() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("running-job-audit.db"))).unwrap();
        save_job_snapshot_with_audit(
            &connection,
            "hc-running-audit",
            "running",
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
            1,
            1,
            false,
            r#"{"version":1}"#,
            None,
            0.05,
        )
        .unwrap();
        assert!(history(&connection, Some(10)).unwrap().is_empty());
        let events: i64 = connection
            .query_row("SELECT COUNT(*) FROM async_job_audit_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(events, 0);
    }

    #[test]
    fn terminal_job_snapshot_creates_one_audit_row_even_when_retried() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("job-audit.db"))).unwrap();
        let checkpoint = r#"{"version":1,"candidate_fingerprint":"fingerprint"}"#;

        for _ in 0..2 {
            save_job_snapshot_with_audit(
                &connection,
                "hc-audit-once",
                "completed",
                "sha256",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                3,
                2,
                2,
                true,
                checkpoint,
                None,
                0.25,
            )
            .unwrap();
        }

        let rows = history(&connection, Some(10)).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].found);
        assert_eq!(rows[0].method, "async-job");
        assert_eq!(rows[0].engine, "rust-async");
        assert_eq!(rows[0].attempts, 2);
        assert_eq!(rows[0].total_candidates, 3);
        assert_eq!(rows[0].plaintext, None);
        assert!(!rows[0].plaintext_encrypted);
    }

    #[test]
    fn terminal_snapshot_rolls_back_when_audit_persistence_fails() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("audit-rollback.db"))).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER reject_async_audit BEFORE INSERT ON crack_sessions
             BEGIN SELECT RAISE(ABORT, 'injected audit persistence failure'); END;",
            )
            .unwrap();

        let result = save_job_snapshot_with_audit(
            &connection,
            "hc-audit-rollback",
            "completed",
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
            2,
            2,
            true,
            r#"{"version":1}"#,
            None,
            0.25,
        );
        assert!(result.is_err());

        // The job snapshot and idempotency event must roll back together with
        // the audit insert; a retry must not be blocked by a half-written event.
        assert!(get_job_history(&connection, "hc-audit-rollback")
            .unwrap()
            .is_none());
        let events: i64 = connection
            .query_row("SELECT COUNT(*) FROM async_job_audit_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(events, 0);
        assert!(history(&connection, Some(10)).unwrap().is_empty());

        connection
            .execute_batch("DROP TRIGGER reject_async_audit;")
            .unwrap();
        save_job_snapshot_with_audit(
            &connection,
            "hc-audit-rollback",
            "completed",
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
            2,
            2,
            true,
            r#"{"version":1}"#,
            None,
            0.25,
        )
        .unwrap();
        assert!(get_job_history(&connection, "hc-audit-rollback")
            .unwrap()
            .is_some());
        assert_eq!(history(&connection, Some(10)).unwrap().len(), 1);
    }

    #[test]
    fn discarding_job_checkpoint_preserves_the_separate_audit_history_row() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("discard-job.db"))).unwrap();
        let id = "hc-discard-checkpoint";
        save_job_snapshot_with_audit(
            &connection,
            id,
            "completed",
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
            3,
            3,
            true,
            r#"{"version":1,"candidate_fingerprint":"stable"}"#,
            None,
            0.25,
        )
        .unwrap();

        let history_before = history(&connection, Some(10)).unwrap();
        assert_eq!(history_before.len(), 1);
        assert!(get_job_history(&connection, id).unwrap().is_some());

        assert!(discard_job_checkpoint(&connection, id).unwrap());
        assert!(get_job_history(&connection, id).unwrap().is_none());
        assert!(!discard_job_checkpoint(&connection, id).unwrap());

        let history_after = history(&connection, Some(10)).unwrap();
        assert_eq!(history_after.len(), history_before.len());
        assert_eq!(history_after[0].target_hash, history_before[0].target_hash);
        let audit_events: i64 = connection
            .query_row("SELECT COUNT(*) FROM async_job_audit_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(audit_events, 0);
    }

    #[test]
    fn failed_job_audit_never_marks_a_match() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("failed-job-audit.db"))).unwrap();
        save_job_snapshot_with_audit(
            &connection,
            "hc-failed-audit",
            "failed",
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            3,
            1,
            1,
            true,
            r#"{"version":1}"#,
            Some("verification failed"),
            0.1,
        )
        .unwrap();
        let rows = history(&connection, Some(10)).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].found);
        assert_eq!(rows[0].user_note.as_deref(), Some("verification failed"));
        assert_eq!(rows[0].plaintext, None);
    }

    #[test]
    fn clear_history_removes_sessions_and_wordlist_metadata_atomically() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("clear-audit.db"))).unwrap();
        log_wordlist(&connection, "one.txt", 10, 100).unwrap();
        log_audit(
            &connection,
            "md5",
            "0cc175b9c0f1b6a831c399e269772661",
            "dictionary",
            false,
            1,
            1,
            0.01,
            100.0,
            Some("one.txt"),
            None,
            None,
            None,
        )
        .unwrap();
        let deleted = clear_history(&connection).unwrap();
        assert_eq!(deleted, (1, 1));
        assert!(history(&connection, None).unwrap().is_empty());
        assert_eq!(stats(&connection).unwrap().wordlists_tracked, 0);
    }

    #[test]
    fn history_filters_match_algorithm_status_query_and_inclusive_dates() {
        let directory = tempdir().unwrap();
        let db_path = directory.path().join("filtered-audit.db");
        let connection = open(Some(&db_path)).unwrap();
        connection
            .execute(
                r#"INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                rate_hps, workers, engine)
               VALUES (?1, 'md5', 'deadbeef00112233445566778899aabb',
                       'dictionary', 1, NULL, NULL, 4, 4, 0.1, 40.0,
                       1, 'sequential')"#,
                params!["2026-12-06 10:00:00 UTC"],
            )
            .unwrap();
        connection
            .execute(
                r#"INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                rate_hps, workers, engine)
               VALUES (?1, 'sha1', 'beef00112233445566778899aabbccddeeff0011',
                       'dictionary', 0, NULL, NULL, 8, 8, 0.2, 40.0,
                       1, 'sequential')"#,
                params!["2026-12-05 10:00:00 UTC"],
            )
            .unwrap();
        connection
            .execute(
                r#"INSERT INTO crack_sessions
               (ts_utc, hash_algo, target_hash, method, found, plaintext,
                plaintext_encrypted, attempts, total_candidates, elapsed_sec,
                rate_hps, workers, engine)
               VALUES (?1, 'md5', 'abcdef00112233445566778899aabbcc',
                       'dictionary', 0, NULL, NULL, 5, 5, 0.1, 50.0,
                       1, 'sequential')"#,
                params!["2026-12-04 10:00:00 UTC"],
            )
            .unwrap();

        let md5 = history_filtered(
            &connection,
            None,
            HistoryFilters {
                algorithm: Some("md5"),
                ..HistoryFilters::default()
            },
        )
        .unwrap();
        assert_eq!(md5.len(), 2);

        let failed = history_filtered(
            &connection,
            None,
            HistoryFilters {
                status: Some("failed"),
                ..HistoryFilters::default()
            },
        )
        .unwrap();
        assert_eq!(failed.len(), 2);

        let substring = history_filtered(
            &connection,
            None,
            HistoryFilters {
                query: Some("BEEF"),
                ..HistoryFilters::default()
            },
        )
        .unwrap();
        assert_eq!(substring.len(), 2);

        let bounded = history_filtered(
            &connection,
            None,
            HistoryFilters {
                date_from: Some("2026-12-05"),
                date_to: Some("2026-12-06"),
                ..HistoryFilters::default()
            },
        )
        .unwrap();
        assert_eq!(bounded.len(), 2);

        let recovered_md5 = history_filtered(
            &connection,
            Some(1),
            HistoryFilters {
                algorithm: Some("md5"),
                status: Some("recovered"),
                date_from: Some("2026-12-06"),
                date_to: Some("2026-12-06"),
                ..HistoryFilters::default()
            },
        )
        .unwrap();
        assert_eq!(recovered_md5.len(), 1);
        assert!(recovered_md5[0].found);
    }

    #[test]
    fn history_filters_reject_invalid_values() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("invalid-filter.db"))).unwrap();
        assert!(history_filtered(
            &connection,
            None,
            HistoryFilters {
                status: Some("unknown"),
                ..HistoryFilters::default()
            }
        )
        .is_err());
        assert!(history_filtered(
            &connection,
            None,
            HistoryFilters {
                date_from: Some("12/06/2026"),
                ..HistoryFilters::default()
            }
        )
        .is_err());
        assert!(history_filtered(
            &connection,
            None,
            HistoryFilters {
                date_from: Some("2026-12-07"),
                date_to: Some("2026-12-06"),
                ..HistoryFilters::default()
            }
        )
        .is_err());
    }

    #[test]
    fn salted_audit_records_persist_salt_metadata() {
        let directory = tempdir().unwrap();
        let connection = open(Some(&directory.path().join("salted-audit.db"))).unwrap();
        log_audit(
            &connection,
            "sha256_pass_salt",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "salted-dictionary",
            false,
            3,
            3,
            0.02,
            150.0,
            Some("candidates.txt"),
            None,
            None,
            Some("pepper"),
        )
        .unwrap();

        let rows = history(&connection, Some(1)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].salt_used.as_deref(), Some("pepper"));
        assert_eq!(rows[0].method, "salted-dictionary");
    }

    #[test]
    fn python_schema_can_be_opened_and_read() {
        let directory = tempdir().unwrap();
        let db_path = directory.path().join("audit_log.db");
        let connection = open(Some(&db_path)).unwrap();
        log_wordlist(&connection, "fixture.txt", 2, 10).unwrap();
        log_audit(
            &connection,
            "md5",
            "0cc175b9c0f1b6a831c399e269772661",
            "dictionary",
            true,
            1,
            2,
            0.01,
            100.0,
            Some("fixture.txt"),
            Some("recovered"),
            Some("hashcrypt-db-test-pass"),
            None,
        )
        .unwrap();
        verify_encryption_passphrase(&connection, "hashcrypt-db-test-pass").unwrap();
        assert!(verify_encryption_passphrase(&connection, "incorrect-passphrase").is_err());
        let decrypted = history_decrypted(&connection, Some(10), "hashcrypt-db-test-pass").unwrap();
        let rows = history(&connection, Some(10)).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].found);
        assert_eq!(rows[0].plaintext, None);
        assert_eq!(decrypted[0].plaintext.as_deref(), Some("recovered"));
        assert_eq!(stats(&connection).unwrap().wordlists_tracked, 1);
    }
    #[test]
    fn legacy_checkout_database_path_is_preserved() {
        let directory = tempfile::tempdir().unwrap();
        let repository = directory.path();
        let manifest = repository.join("rust");
        let legacy = repository.join("data").join("audit_log.db");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::create_dir_all(&manifest).unwrap();
        fs::write(&legacy, []).unwrap();

        assert_eq!(
            legacy_checkout_db_path(&manifest),
            Some(legacy),
            "Rust must select the same existing checkout database as Python",
        );
    }

    #[test]
    fn missing_legacy_checkout_database_does_not_override_user_data() {
        let directory = tempfile::tempdir().unwrap();
        let manifest = directory.path().join("rust");
        fs::create_dir_all(&manifest).unwrap();
        assert_eq!(legacy_checkout_db_path(&manifest), None);
    }
}
