use crate::utc_time;
use axum::{
    extract::{DefaultBodyLimit, Json, Path, Query, Request, State},
    handler::Handler,
    http::{
        header::{AUTHORIZATION, CACHE_CONTROL, HOST, ORIGIN},
        HeaderMap, HeaderValue, Method, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use rand::{rngs::SysRng, TryRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

use hashcrypt_rs::{digest_hex, expected_hex_len, identify_hash, normalize_algorithm, FORMATS};

#[derive(Debug, Deserialize)]
struct HashRequest {
    algorithm: String,
    value: String,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Debug, Serialize)]
struct HashResponse {
    algorithm: String,
    digest: String,
}

#[derive(Debug, Serialize)]
struct FormatEntry {
    name: &'static str,
    label: &'static str,
    family: &'static str,
    mode: &'static str,
    digest_length: usize,
    supports_hashing: bool,
    identifiable: bool,
    candidate_search: bool,
    supports_hashlist: bool,
    hashlist_target_limit: Option<usize>,
    candidate_limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct FormatResponse {
    api_version: u8,
    backend: &'static str,
    formats: Vec<FormatEntry>,
}

#[derive(Debug, Deserialize)]
struct SaltedSearchRequest {
    algorithm: String,
    target: String,
    salt: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BcryptSearchRequest {
    target: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Md5cryptSearchRequest {
    target: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Sha512cryptSearchRequest {
    target: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PhpassSearchRequest {
    target: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LmSearchRequest {
    target: String,
    candidates: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct IdentifyRequest {
    value: String,
}

#[derive(Debug, Serialize)]
struct ApiV1Error {
    api_version: u8,
    error: String,
}

fn api_v1_error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ApiV1Error>) {
    (
        status,
        Json(ApiV1Error {
            api_version: API_VERSION,
            error: message.into(),
        }),
    )
}

#[derive(Debug, Deserialize)]
struct ApiV1HashRequest {
    algorithm: String,
    value: String,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Debug, Serialize)]
struct ApiV1HashResponse {
    api_version: u8,
    algorithm: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct ApiV1BenchmarkRequest {
    algorithms: Vec<String>,
    seconds: f64,
}

#[derive(Debug, Serialize)]
struct ApiV1BenchmarkResult {
    algorithm: String,
    name: String,
    candidates: usize,
    elapsed: f64,
    rate: f64,
}

#[derive(Debug, Serialize)]
struct ApiV1BenchmarkResponse {
    api_version: u8,
    backend: &'static str,
    results: Vec<ApiV1BenchmarkResult>,
    count: usize,
    seconds: f64,
    audit_saved: bool,
}

#[derive(Debug, Deserialize)]
struct ApiV1IdentifyRequest {
    hash: String,
}

#[derive(Debug, Serialize)]
struct ApiV1IdentifyResponse {
    input: String,
    candidates: Vec<String>,
    ambiguous: bool,
}

#[derive(Debug, Deserialize)]
struct ApiV1MutationRequest {
    words: Vec<String>,
    rules: Vec<String>,
    #[serde(default)]
    max_candidates: Option<usize>,
}

#[derive(Debug, Serialize)]
struct ApiV1MutationResponse {
    api_version: u8,
    rules: Vec<String>,
    candidate_count: usize,
    candidates: Vec<String>,
}

const API_V1_MUTATION_MAX_WORDS: usize = 10_000;
const API_V1_MUTATION_MAX_WORD_BYTES: usize = 256;
const API_V1_MUTATION_MAX_INPUT_BYTES: usize = 1024 * 1024;
const API_V1_MUTATION_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const API_V1_MUTATION_MAX_CANDIDATES: usize = 50_000;

fn format_label(name: &str) -> &'static str {
    match name {
        "md4" => "MD4",
        "md5" => "MD5",
        "ntlm" => "NTLM",
        "sha1" => "SHA-1",
        "sha224" => "SHA-224",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        "sha512_224" => "SHA-512/224",
        "sha512_256" => "SHA-512/256",
        "sha3_224" => "SHA3-224",
        "sha3_256" => "SHA3-256",
        "sha3_384" => "SHA3-384",
        "sha3_512" => "SHA3-512",
        "ripemd160" => "RIPEMD-160",
        "blake2b" => "BLAKE2b-512",
        "blake2s" => "BLAKE2s-256",
        "bcrypt" => "bcrypt",
        "md5crypt" => "MD5-crypt (Unix $1$)",
        "sha256crypt" => "SHA-256crypt",
        "sha512crypt" => "SHA-512crypt",
        "phpass" => "PHPass portable",
        "lm" => "LanManager (LM)",
        "joomla_md5" => "Joomla salted MD5",
        "django_sha1" => "Django SHA-1",
        "django_pbkdf2_sha256" => "Django PBKDF2-SHA256",
        "django_pbkdf2_sha1" => "Django PBKDF2-SHA1",
        "pbkdf2_sha1" => "PBKDF2-SHA1",
        "pbkdf2_sha256" => "PBKDF2-SHA256",
        "pbkdf2_sha512" => "PBKDF2-SHA512",
        "drupal7" => "Drupal 7",
        "aspnet_identity_v3" => "ASP.NET Identity V3",
        "netntlmv1" => "NetNTLMv1",
        "netntlmv2" => "NetNTLMv2",
        "wpa_pmkid" => "WPA/WPA2 PMKID (22000)",
        "wpa_eapol" => "WPA EAPOL handshake (22000)",
        "krb5tgs" => "Kerberos 5 TGS-REP (etype 23)",
        "krb5asrep" => "Kerberos 5 AS-REP (etype 23)",
        "scrypt" => "scrypt (PHC)",
        "argon2" => "Argon2 (id/i/d)",
        "md5_pass_salt" => "MD5(pass + salt)",
        "md5_salt_pass" => "MD5(salt + pass)",
        "sha1_pass_salt" => "SHA-1(pass + salt)",
        "sha1_salt_pass" => "SHA-1(salt + pass)",
        "sha256_pass_salt" => "SHA-256(pass + salt)",
        "sha256_salt_pass" => "SHA-256(salt + pass)",
        "sha512_pass_salt" => "SHA-512(pass + salt)",
        "sha512_salt_pass" => "SHA-512(salt + pass)",
        _ => "Unknown",
    }
}

fn format_family(name: &str) -> &'static str {
    match name {
        "md4" | "md5" => "md",
        "ntlm" => "windows",
        "sha1" => "sha1",
        "sha224" | "sha256" | "sha384" | "sha512" | "sha512_224" | "sha512_256" => "sha2",
        "sha3_224" | "sha3_256" | "sha3_384" | "sha3_512" => "sha3",
        "ripemd160" => "ripemd",
        "blake2b" | "blake2s" => "blake2",
        "bcrypt" => "bcrypt",
        "md5crypt" => "md5crypt",
        "sha256crypt" => "sha256crypt",
        "sha512crypt" => "sha512crypt",
        "phpass" => "phpass",
        "lm" | "netntlmv1" | "netntlmv2" => "windows",
        "joomla_md5" => "md",
        "django_sha1" => "sha1",
        "django_pbkdf2_sha256"
        | "django_pbkdf2_sha1"
        | "pbkdf2_sha1"
        | "pbkdf2_sha256"
        | "pbkdf2_sha512" => "pbkdf2",
        "drupal7" => "drupal",
        "aspnet_identity_v3" => "aspnet",
        "wpa_pmkid" | "wpa_eapol" => "wpa",
        "krb5tgs" | "krb5asrep" => "kerberos",
        "scrypt" => "scrypt",
        "argon2" => "argon2",
        "md5_pass_salt" | "md5_salt_pass" => "md",
        "sha1_pass_salt" | "sha1_salt_pass" => "sha1",
        "sha256_pass_salt" | "sha512_pass_salt" | "sha256_salt_pass" | "sha512_salt_pass" => "sha2",
        _ => "other",
    }
}

#[derive(Debug, Clone, Deserialize)]
struct JobSearchRequest {
    algorithm: String,
    target: String,
    #[serde(default)]
    salt: Option<String>,
    candidates: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    max_candidates: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
struct HashlistJobRequest {
    hashlist_wordlist_id: String,
    wordlist_id: String,
    #[serde(default)]
    default_algorithm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashlistCheckpointMatch {
    algorithm: String,
    target: String,
    candidate_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashlistCheckpointData {
    targets: Vec<hashcrypt_rs::HashTarget>,
    #[serde(default)]
    matches: Vec<HashlistCheckpointMatch>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum JobStatus {
    Queued,
    Running,
    Paused,
    Interrupted,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobCheckpoint {
    version: u8,
    algorithm: String,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hashlist: Option<HashlistCheckpointData>,
    salt: Option<String>,
    next_index: usize,
    total_candidates: usize,
    attempts: usize,
    candidate_fingerprint: String,
    #[serde(default)]
    found: bool,
    matched: Option<hashcrypt_rs::HashMatch>,
}

#[derive(Debug, Deserialize)]
struct ResumeJobRequest {
    checkpoint: JobCheckpoint,
    candidates: Vec<String>,
}

#[derive(Debug, Serialize)]
struct JobCreatedResponse {
    id: String,
    status: JobStatus,
    total_candidates: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_count: Option<usize>,
}

#[derive(Debug, Serialize)]
struct JobStatusResponse {
    id: String,
    status: JobStatus,
    algorithm: String,
    next_index: usize,
    total_candidates: usize,
    attempts: usize,
    matched: bool,
    matched_candidate: Option<String>,
    target_count: usize,
    matched_count: usize,
    elapsed_seconds: Option<f64>,
    rate_per_second: Option<f64>,
    eta_seconds: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct JobRecord {
    algorithm: String,
    target: String,
    salt: Option<String>,
    candidates: Vec<String>,
    candidate_fingerprint: String,
    next_index: usize,
    attempts: usize,
    elapsed_sec: f64,
    started_at: Instant,
    attempts_at_start: usize,
    matched: Option<hashcrypt_rs::HashMatch>,
    targets: Vec<hashcrypt_rs::HashTarget>,
    pending_targets: Arc<Vec<hashcrypt_rs::HashTarget>>,
    matches: Vec<hashcrypt_rs::HashMatch>,
    status: JobStatus,
    // A terminal state remains active for History-clear purposes until its
    // final async-job snapshot and audit event are committed atomically.
    persistence_pending: bool,
    // True while the worker is verifying the candidate outside the job-store lock.
    // Paused checkpoint reads wait for this boundary before returning durable state.
    in_flight: bool,
    error: Option<String>,
}

fn is_active_job_status(status: JobStatus) -> bool {
    matches!(
        status,
        JobStatus::Queued | JobStatus::Running | JobStatus::Paused
    )
}

fn has_active_jobs(jobs: &HashMap<String, JobRecord>) -> bool {
    jobs.values()
        .any(|job| job.persistence_pending || is_active_job_status(job.status))
}

fn job_status_name(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Queued => "queued",
        JobStatus::Running => "running",
        JobStatus::Paused => "paused",
        JobStatus::Interrupted => "interrupted",
        JobStatus::Completed => "completed",
        JobStatus::Cancelled => "cancelled",
        JobStatus::Failed => "failed",
    }
}

fn persisted_job_status(status: &str) -> &str {
    match status {
        // These states belong to the previous server process. A restart loses
        // the in-memory worker, so the durable snapshot is resumable, not live.
        "queued" | "running" | "paused" => "interrupted",
        other => other,
    }
}

fn live_job_metrics(job: &JobRecord) -> (f64, Option<f64>, Option<u64>) {
    let elapsed = if matches!(job.status, JobStatus::Queued | JobStatus::Running) {
        job.started_at.elapsed().as_secs_f64()
    } else {
        job.elapsed_sec
    };
    let attempts_since_start = job.attempts.saturating_sub(job.attempts_at_start);
    let rate = if elapsed.is_finite() && elapsed > 0.0 && attempts_since_start > 0 {
        Some(attempts_since_start as f64 / elapsed)
    } else if !matches!(job.status, JobStatus::Queued | JobStatus::Running)
        && elapsed.is_finite()
        && elapsed > 0.0
        && job.attempts > 0
    {
        Some(job.attempts as f64 / elapsed)
    } else {
        None
    };
    let remaining = job.candidates.len().saturating_sub(job.next_index);
    let eta = if job.status == JobStatus::Running && remaining > 0 {
        rate.filter(|value| value.is_finite() && *value > 0.0)
            .map(|value| ((remaining as f64 / value).ceil()).clamp(0.0, u64::MAX as f64) as u64)
    } else {
        None
    };
    (elapsed.max(0.0), rate, eta)
}

#[derive(Debug, Serialize)]
struct JobHistoryResponse {
    jobs: Vec<crate::db::JobHistoryRow>,
}

#[derive(Serialize)]
struct V1JobProgress {
    completed: i64,
    total: i64,
    percent: f64,
}

#[derive(Serialize)]
struct V1Job {
    id: String,
    status: String,
    algorithm: String,
    progress: V1JobProgress,
    attempts: i64,
    matched: bool,
    target_count: i64,
    matched_count: i64,
    elapsed_seconds: Option<f64>,
    rate_per_second: Option<f64>,
    eta_seconds: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
struct V1JobCapabilities {
    read: bool,
    read_detail: bool,
    create: bool,
    pause: bool,
    resume: bool,
    cancel: bool,
    checkpoint: bool,
    discard_checkpoint: bool,
}

#[derive(Serialize)]
struct V1JobsResponse {
    api_version: u8,
    backend: &'static str,
    capabilities: V1JobCapabilities,
    jobs: Vec<V1Job>,
}

#[derive(Debug, Serialize)]
struct V1JobCheckpointResponse {
    api_version: u8,
    backend: &'static str,
    checkpoint: JobCheckpoint,
}

#[derive(Debug, Serialize)]
struct V1JobCheckpointDiscardResponse {
    api_version: u8,
    backend: &'static str,
    id: String,
    discarded: bool,
}

#[derive(Debug, Serialize)]
struct V1JobCreatedResponse {
    api_version: u8,
    backend: &'static str,
    #[serde(flatten)]
    job: JobCreatedResponse,
}

#[derive(Debug, Serialize)]
struct V1JobStatusResponse {
    api_version: u8,
    backend: &'static str,
    #[serde(flatten)]
    job: JobStatusResponse,
}

#[derive(Debug, Deserialize, Default)]
struct V1ReportsQuery {
    days: Option<usize>,
}

#[derive(Debug, Serialize)]
struct V1ReportsResponse {
    api_version: u8,
    backend: &'static str,
    report: crate::db::AuditReport,
}

#[derive(Debug, Deserialize, Default)]
struct V1HistoryQuery {
    algo: Option<String>,
    status: Option<String>,
    q: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
    include_plaintext: Option<String>,
}

struct NormalizedV1HistoryFilters {
    algorithm: Option<&'static str>,
    status: Option<&'static str>,
    query: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Serialize)]
struct V1AuditHistoryRow {
    id: i64,
    ts_utc: String,
    hash_algo: String,
    target_hash: String,
    method: String,
    found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext: Option<String>,
    plaintext_encrypted: bool,
    attempts: i64,
    total_candidates: i64,
    elapsed_sec: f64,
    rate_hps: f64,
    workers: i64,
    engine: String,
}

#[derive(Serialize)]
struct V1HistoryResponse {
    api_version: u8,
    backend: &'static str,
    limit: usize,
    offset: usize,
    stats: crate::db::AuditStats,
    history: Vec<V1AuditHistoryRow>,
}

#[derive(Serialize)]
struct V1HistoryExportResponse {
    api_version: u8,
    backend: &'static str,
    exported_at: String,
    count: usize,
    filters: V1HistoryExportFilters,
    history: Vec<V1AuditHistoryRow>,
}

#[derive(Debug, Serialize)]
struct V1HistoryClearResponse {
    api_version: u8,
    backend: &'static str,
    sessions_deleted: usize,
    wordlists_deleted: usize,
}

#[derive(Serialize)]
struct V1HistoryExportFilters {
    algorithm: Option<String>,
    status: String,
    query: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HistoryUnlockRequest {
    passphrase: String,
}

#[derive(Debug, Serialize)]
struct HistoryUnlockResponse {
    api_version: u8,
    backend: &'static str,
    unlocked: bool,
    session_token: String,
    expires_in_seconds: u64,
}

#[derive(Debug, Serialize)]
struct HistoryLockResponse {
    api_version: u8,
    backend: &'static str,
    locked: bool,
}

#[derive(Clone)]
struct HistoryUnlockSession {
    passphrase: Vec<u8>,
    expires_at: Instant,
}

const HISTORY_UNLOCK_TTL: Duration = Duration::from_secs(15 * 60);
const HISTORY_UNLOCK_MAX_SESSIONS: usize = 16;

static HISTORY_UNLOCK_SESSIONS: OnceLock<Mutex<HashMap<String, HistoryUnlockSession>>> =
    OnceLock::new();

fn history_unlock_sessions() -> &'static Mutex<HashMap<String, HistoryUnlockSession>> {
    HISTORY_UNLOCK_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn new_history_unlock_token() -> Result<String, (StatusCode, String)> {
    let mut bytes = [0u8; 32];
    SysRng.try_fill_bytes(&mut bytes).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "operating system randomness is unavailable".to_string(),
        )
    })?;
    Ok(hex::encode(bytes))
}

fn purge_expired_history_unlock_sessions(
    sessions: &mut HashMap<String, HistoryUnlockSession>,
    now: Instant,
) {
    sessions.retain(|_, session| {
        if session.expires_at <= now {
            session.passphrase.fill(0);
            false
        } else {
            true
        }
    });
}

async fn create_history_unlock_session(passphrase: String) -> Result<String, (StatusCode, String)> {
    let now = Instant::now();
    let mut sessions = history_unlock_sessions().lock().await;
    purge_expired_history_unlock_sessions(&mut sessions, now);
    while sessions.len() >= HISTORY_UNLOCK_MAX_SESSIONS {
        let oldest = sessions
            .iter()
            .min_by_key(|(_, session)| session.expires_at)
            .map(|(key, _)| key.clone());
        if let Some(oldest_key) = oldest {
            if let Some(mut evicted) = sessions.remove(&oldest_key) {
                evicted.passphrase.fill(0);
            }
        } else {
            break;
        }
    }
    let token = new_history_unlock_token()?;
    sessions.insert(
        token.clone(),
        HistoryUnlockSession {
            passphrase: passphrase.into_bytes(),
            expires_at: now + HISTORY_UNLOCK_TTL,
        },
    );
    Ok(token)
}

async fn get_history_unlock_passphrase(token: &str) -> Option<String> {
    if token.is_empty() || token.len() > 128 {
        return None;
    }
    let now = Instant::now();
    let mut sessions = history_unlock_sessions().lock().await;
    purge_expired_history_unlock_sessions(&mut sessions, now);
    let matched_key = sessions
        .keys()
        .find(|stored| constant_time_token_eq(token, stored))
        .cloned()?;
    let session = sessions.get_mut(&matched_key)?;
    session.expires_at = now + HISTORY_UNLOCK_TTL;
    String::from_utf8(session.passphrase.clone()).ok()
}

async fn revoke_history_unlock_session(token: &str) -> bool {
    if token.is_empty() || token.len() > 128 {
        return false;
    }
    let mut sessions = history_unlock_sessions().lock().await;
    let matched_key = sessions
        .keys()
        .find(|stored| constant_time_token_eq(token, stored))
        .cloned();
    if let Some(key) = matched_key {
        if let Some(mut session) = sessions.remove(&key) {
            session.passphrase.fill(0);
            return true;
        }
    }
    false
}

async fn history_passphrase_for_request(
    headers: &HeaderMap,
    include_plaintext: bool,
) -> Result<Option<String>, (StatusCode, Json<ApiV1Error>)> {
    if !include_plaintext {
        return Ok(None);
    }
    if let Some(value) = headers.get("x-hashcrypt-unlock-token") {
        let token = value.to_str().map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiV1Error {
                    api_version: API_VERSION,
                    error: "history unlock token is invalid".to_string(),
                }),
            )
        })?;
        return get_history_unlock_passphrase(token)
            .await
            .map(Some)
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(ApiV1Error {
                        api_version: API_VERSION,
                        error: "history unlock session is missing or expired".to_string(),
                    }),
                )
            });
    }
    if let Ok(passphrase) = std::env::var("HASHCRYPT_ENCRYPTION_PASSPHRASE") {
        hashcrypt_rs::crypto::validate_passphrase(&passphrase).map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiV1Error {
                    api_version: API_VERSION,
                    error: "configured history encryption passphrase is invalid".to_string(),
                }),
            )
        })?;
        return Ok(Some(passphrase));
    }
    Err((
        StatusCode::UNAUTHORIZED,
        Json(ApiV1Error {
            api_version: API_VERSION,
            error: "unlock history before requesting plaintext".to_string(),
        }),
    ))
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers
}

fn job_target_count(job: &JobRecord) -> usize {
    if job.targets.is_empty() {
        1
    } else {
        job.targets.len()
    }
}

fn job_match_count(job: &JobRecord) -> usize {
    if job.targets.is_empty() {
        usize::from(job.matched.is_some())
    } else {
        job.matches.len()
    }
}

fn persisted_job_target_counts(
    algorithm: &str,
    checkpoint_json: &str,
    matched: bool,
) -> (usize, usize) {
    if algorithm == "hashlist" {
        if let Ok(checkpoint) = serde_json::from_str::<JobCheckpoint>(checkpoint_json) {
            if let Some(data) = checkpoint.hashlist {
                return (data.targets.len(), data.matches.len());
            }
        }
        (0, 0)
    } else {
        (1, usize::from(matched))
    }
}

fn checkpoint_for_job(job: &JobRecord) -> Result<JobCheckpoint, String> {
    let (target, hashlist, found, matched) = if job.targets.is_empty() {
        (
            job.target.clone(),
            None,
            job.matched.is_some(),
            job.matched.clone(),
        )
    } else {
        let data = HashlistCheckpointData {
            targets: job.targets.clone(),
            matches: job
                .matches
                .iter()
                .map(|item| HashlistCheckpointMatch {
                    algorithm: item.algorithm.clone(),
                    target: item.target.clone(),
                    candidate_index: item.candidate_index,
                })
                .collect(),
        };
        (
            "hashlist".to_string(),
            Some(data),
            job.matches.len() == job.targets.len(),
            None,
        )
    };
    let fingerprint = if job.candidate_fingerprint.is_empty() {
        candidate_fingerprint(&job.candidates)?
    } else {
        job.candidate_fingerprint.clone()
    };
    Ok(JobCheckpoint {
        version: JOB_CHECKPOINT_VERSION,
        algorithm: job.algorithm.clone(),
        target,
        hashlist,
        salt: job.salt.clone(),
        next_index: job.next_index,
        total_candidates: job.candidates.len(),
        attempts: job.attempts,
        candidate_fingerprint: fingerprint,
        found,
        matched,
    })
}

async fn persist_job_snapshot(id: String, job: JobRecord) -> Result<(), String> {
    // Snapshot callers may race after releasing the live job-store lock. Serialize
    // durable writes, then re-read the authoritative in-memory record so a
    // delayed older snapshot can never overwrite newer progress or a terminal
    // lifecycle transition in SQLite.
    let _persist_guard = job_persist_lock().lock().await;
    let job = {
        let store = job_store().lock().await;
        store.get(&id).cloned().unwrap_or(job)
    };
    let persisted_status = job.status;
    let terminal_write = matches!(
        &persisted_status,
        JobStatus::Completed | JobStatus::Cancelled | JobStatus::Failed
    );
    let mut checkpoint = checkpoint_for_job(&job)?;
    // Never persist a recovered candidate in the job database. The live API
    // can still return it to the local caller while the process is running.
    checkpoint.matched = None;
    let checkpoint_json = serde_json::to_string(&checkpoint).map_err(|error| error.to_string())?;
    let status = match job.status {
        JobStatus::Queued => "queued",
        JobStatus::Running => "running",
        JobStatus::Paused => "paused",
        JobStatus::Interrupted => "interrupted",
        JobStatus::Completed => "completed",
        JobStatus::Cancelled => "cancelled",
        JobStatus::Failed => "failed",
    };
    let persist_id = id.clone();
    tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        crate::db::save_job_snapshot_with_audit_and_salt(
            &connection,
            &persist_id,
            status,
            &job.algorithm,
            &job.target,
            job.candidates.len(),
            job.next_index,
            job.attempts,
            job.matched.is_some() || !job.matches.is_empty(),
            &checkpoint_json,
            job.error.as_deref(),
            job.elapsed_sec,
            job.salt.as_deref(),
        )
        .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())??;

    // History clear treats a terminal job with an uncommitted audit row as
    // active. Release that guard only after the snapshot + audit event commit.
    if terminal_write {
        let mut store = job_store().lock().await;
        if let Some(current) = store.get_mut(&id) {
            if current.status == persisted_status {
                current.persistence_pending = false;
            }
        }
    }
    Ok(())
}

async fn list_persisted_jobs_v1() -> Result<Json<V1JobsResponse>, (StatusCode, String)> {
    let mut rows = tokio::task::spawn_blocking(|| {
        let connection = crate::db::open(None).map_err(|_| ())?;
        crate::db::list_job_history(&connection, 100).map_err(|_| ())
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "job history is temporarily unavailable".to_string(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "job history is temporarily unavailable".to_string(),
        )
    })?;
    let live_store = job_store().lock().await;
    let jobs = rows
        .drain(..)
        .map(|mut row| {
            if let Some(job) = live_store.get(&row.id) {
                let total = job.candidates.len().min(i64::MAX as usize) as i64;
                let completed = job
                    .next_index
                    .min(job.candidates.len())
                    .min(i64::MAX as usize) as i64;
                let percent = if total > 0 {
                    (completed as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                };
                let (elapsed_seconds, rate_per_second, eta_seconds) = live_job_metrics(job);
                V1Job {
                    id: row.id,
                    status: job_status_name(job.status).to_string(),
                    algorithm: job.algorithm.clone(),
                    progress: V1JobProgress {
                        completed,
                        total,
                        percent,
                    },
                    attempts: job.attempts.min(i64::MAX as usize) as i64,
                    matched: job.matched.is_some() || !job.matches.is_empty(),
                    target_count: job_target_count(job).min(i64::MAX as usize) as i64,
                    matched_count: job_match_count(job).min(i64::MAX as usize) as i64,
                    elapsed_seconds: Some(elapsed_seconds),
                    rate_per_second,
                    eta_seconds,
                    error: job.error.clone(),
                }
            } else {
                // A persisted queued/running/paused job without a live in-memory
                // record belongs to a previous process and is resumable, not active.
                row.status = persisted_job_status(&row.status).to_string();
                let total = row.total_candidates.max(0);
                let completed = row.next_index.clamp(0, total);
                let percent = if total > 0 {
                    (completed as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                };
                let (target_count, matched_count) =
                    persisted_job_target_counts(&row.algorithm, &row.checkpoint_json, row.matched);
                V1Job {
                    id: row.id,
                    status: row.status,
                    algorithm: row.algorithm,
                    progress: V1JobProgress {
                        completed,
                        total,
                        percent,
                    },
                    attempts: row.attempts.max(0),
                    matched: row.matched,
                    target_count: target_count.min(i64::MAX as usize) as i64,
                    matched_count: matched_count.min(i64::MAX as usize) as i64,
                    elapsed_seconds: None,
                    rate_per_second: None,
                    eta_seconds: None,
                    error: row.error,
                }
            }
        })
        .collect();
    Ok(Json(V1JobsResponse {
        api_version: API_VERSION,
        backend: "rust",
        capabilities: V1JobCapabilities {
            read: true,
            read_detail: true,
            create: true,
            pause: true,
            resume: true,
            cancel: true,
            checkpoint: true,
            discard_checkpoint: true,
        },
        jobs,
    }))
}

async fn list_persisted_jobs() -> Result<Json<JobHistoryResponse>, (StatusCode, String)> {
    let mut rows = tokio::task::spawn_blocking(|| {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        crate::db::list_job_history(&connection, 100).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?;
    // A process-local queued/running/paused worker cannot survive a server
    // restart. Its durable checkpoint remains resumable with the exact
    // original ordered candidate list, but must never be shown as live.
    for row in &mut rows {
        row.status = persisted_job_status(&row.status).to_string();
    }
    Ok(Json(JobHistoryResponse { jobs: rows }))
}

#[derive(Clone, Default)]
struct ApiAuthConfig {
    token: Option<String>,
}

fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let provided = provided.as_bytes();
    let expected = expected.as_bytes();
    let mut difference = provided.len() ^ expected.len();
    for index in 0..provided.len().max(expected.len()) {
        difference |= usize::from(
            provided.get(index).copied().unwrap_or(0) ^ expected.get(index).copied().unwrap_or(0),
        );
    }
    difference == 0 && !expected.is_empty()
}

fn local_host_is_allowed(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (hostname, port_opt) = if let Some(rest) = lower.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        if after.is_empty() {
            ("::1", None)
        } else if let Some(port) = after.strip_prefix(':') {
            ("::1", Some(port))
        } else {
            return false;
        }
    } else if let Some((h, port)) = lower.split_once(':') {
        (h, Some(port))
    } else {
        (lower.as_str(), None)
    };
    if !matches!(hostname, "127.0.0.1" | "localhost" | "::1") {
        return false;
    }
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if port.parse::<u16>().map(|p| p == 0).unwrap_or(true) {
            return false;
        }
    }
    true
}

fn request_origin_is_local_and_same_origin(
    method: &Method,
    host: Option<&str>,
    origin: Option<&str>,
) -> bool {
    match host {
        Some(host) => {
            if !local_host_is_allowed(host) {
                return false;
            }
            if matches!(
                *method,
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            ) {
                if let Some(origin) = origin {
                    return origin.eq_ignore_ascii_case(&format!("http://{host}"));
                }
            }
            true
        }
        // Reject any browser-originated request that omitted Host (for example HTTP/1.0 CSRF).
        None => origin.is_none(),
    }
}

async fn require_api_token(
    State(config): State<ApiAuthConfig>,
    request: Request,
    next: Next,
) -> Response {
    let host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| request.uri().authority().map(|value| value.as_str()));
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !request_origin_is_local_and_same_origin(request.method(), host, origin) {
        return (
            StatusCode::FORBIDDEN,
            "request Host or Origin is not allowed",
        )
            .into_response();
    }
    if let Some(expected) = config.token.as_deref() {
        let provided = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if !provided
            .map(|value| constant_time_token_eq(value, expected))
            .unwrap_or(false)
        {
            return (
                StatusCode::UNAUTHORIZED,
                "missing or invalid API bearer token",
            )
                .into_response();
        }
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers
        .entry(CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    headers
        .entry("x-content-type-options")
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    response
}

type JobStore = Arc<Mutex<HashMap<String, JobRecord>>>;
static JOBS: OnceLock<JobStore> = OnceLock::new();
static JOB_PERSIST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static JOB_LIFECYCLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

fn job_store() -> &'static JobStore {
    JOBS.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

fn job_persist_lock() -> &'static Mutex<()> {
    JOB_PERSIST_LOCK.get_or_init(|| Mutex::new(()))
}

fn job_lifecycle_lock() -> &'static Mutex<()> {
    JOB_LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()))
}

fn canonical_job_algorithm(value: &str) -> Result<String, (StatusCode, String)> {
    let normalized = value.trim().to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "bcrypt" | "sha512crypt" | "phpass" | "lm"
    ) {
        return Ok(normalized);
    }
    hashcrypt_rs::normalize_algorithm(value)
        .map(str::to_string)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))
}

fn candidate_fingerprint(candidates: &[String]) -> Result<String, String> {
    let mut hasher = Sha256::new();
    for candidate in candidates {
        let length = u64::try_from(candidate.len())
            .map_err(|_| "candidate length cannot be represented".to_string())?;
        hasher.update(length.to_le_bytes());
        hasher.update(candidate.as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

const API_VERSION: u8 = 1;
const JOB_CHECKPOINT_VERSION: u8 = 2;
const MAX_HASHLIST_CHECKPOINT_TARGET_BYTES: usize = 10 * 1024 * 1024;
const MAX_CHECKPOINT_CANDIDATE_BYTES: usize = 64 * 1024 * 1024;

fn validate_hashlist_checkpoint(
    checkpoint: &JobCheckpoint,
    candidates: &[String],
) -> Result<HashlistCheckpointData, (StatusCode, String)> {
    if checkpoint.salt.is_some() || checkpoint.matched.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "hashlist checkpoints cannot contain a single-target salt or match".to_string(),
        ));
    }
    if checkpoint.target.len() > MAX_HASHLIST_CHECKPOINT_TARGET_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "hashlist checkpoint metadata exceeds the 10 MiB limit".to_string(),
        ));
    }
    // Hashlist checkpoint data is part of the typed outer request; do not deserialize
    // a second user-controlled JSON document from the target string.
    let data = checkpoint.hashlist.clone().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "hashlist checkpoint metadata is missing".to_string(),
        )
    })?;
    // Keep the accepted checkpoint schema narrow even when the JSON document is within
    // the overall byte limit. These limits bound downstream validation and cloning work.
    if data.targets.iter().any(|item| {
        item.algorithm.is_empty()
            || item.algorithm.len() > 64
            || item.target.is_empty()
            || item.target.len() > 16_384
    }) || data.matches.len() > data.targets.len()
        || data.matches.iter().any(|item| {
            item.algorithm.is_empty()
                || item.algorithm.len() > 64
                || item.target.is_empty()
                || item.target.len() > 16_384
        })
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "hashlist checkpoint contains fields or match counts outside the supported limits"
                .to_string(),
        ));
    }
    verify_hashlist_targets(&data.targets, candidates.len())?;
    let encoded_targets = data
        .targets
        .iter()
        .map(|item| format!("{}:{}", item.algorithm, item.target))
        .collect::<Vec<_>>()
        .join("\n");
    let parsed_targets = hashcrypt_rs::parse_hashlist(&encoded_targets, None).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "hashlist checkpoint contains an invalid target".to_string(),
        )
    })?;
    if parsed_targets != data.targets {
        return Err((
            StatusCode::BAD_REQUEST,
            "hashlist checkpoint targets are not canonical or contain duplicates".to_string(),
        ));
    }
    if checkpoint.found {
        if data.matches.len() != data.targets.len() {
            return Err((
                StatusCode::BAD_REQUEST,
                "hashlist checkpoint match flag is inconsistent".to_string(),
            ));
        }
        return Err((StatusCode::CONFLICT,
            "all hashlist targets were already matched; inspect the completed job instead of resuming it".to_string()));
    }
    if data.matches.len() >= data.targets.len() {
        return Err((
            StatusCode::BAD_REQUEST,
            "hashlist checkpoint match count is inconsistent".to_string(),
        ));
    }
    let mut matched_keys = std::collections::HashSet::new();
    for item in &data.matches {
        if item.candidate_index >= checkpoint.next_index
            || item.candidate_index >= candidates.len()
            || !data
                .targets
                .iter()
                .any(|target| target.algorithm == item.algorithm && target.target == item.target)
            || !matched_keys.insert((item.algorithm.clone(), item.target.clone()))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "hashlist checkpoint match metadata is inconsistent".to_string(),
            ));
        }
        let target = hashcrypt_rs::HashTarget {
            algorithm: item.algorithm.clone(),
            target: item.target.clone(),
        };
        let candidate = candidates[item.candidate_index].clone();
        let verified = hashcrypt_rs::search_hashlist(&[target], &[candidate])
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
        if verified.matches.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "hashlist checkpoint contains a match that does not verify".to_string(),
            ));
        }
    }
    Ok(data)
}

fn validate_checkpoint(
    checkpoint: &JobCheckpoint,
    candidates: &[String],
) -> Result<Option<HashlistCheckpointData>, (StatusCode, String)> {
    if candidates.is_empty() || candidates.len() > WORDLIST_MAX_ENTRIES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "checkpoint candidate list must contain between 1 and 250,000 entries".to_string(),
        ));
    }
    let candidate_bytes = candidates.iter().try_fold(0usize, |total, candidate| {
        if candidate.len() > WORDLIST_MAX_ENTRY_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "checkpoint candidates must not exceed 4 KiB each".to_string(),
            ));
        }
        total.checked_add(candidate.len()).ok_or_else(|| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "checkpoint candidate size overflow".to_string(),
            )
        })
    })?;
    if candidate_bytes > MAX_CHECKPOINT_CANDIDATE_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "checkpoint candidate data exceeds the 64 MiB limit".to_string(),
        ));
    }
    if checkpoint.version != JOB_CHECKPOINT_VERSION
        || checkpoint.total_candidates != candidates.len()
        || checkpoint.next_index > checkpoint.total_candidates
        || checkpoint.attempts != checkpoint.next_index
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "checkpoint version or progress metadata is invalid".to_string(),
        ));
    }
    let supplied_fingerprint =
        candidate_fingerprint(candidates).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    if checkpoint.candidate_fingerprint != supplied_fingerprint {
        return Err((
            StatusCode::BAD_REQUEST,
            "checkpoint does not match the supplied ordered candidate list".to_string(),
        ));
    }
    if checkpoint.algorithm == "hashlist" {
        return validate_hashlist_checkpoint(checkpoint, candidates).map(Some);
    }
    if checkpoint.hashlist.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "non-hashlist checkpoint cannot contain hashlist metadata".to_string(),
        ));
    }
    if checkpoint.found && checkpoint.matched.is_none() {
        return Err((
            StatusCode::CONFLICT,
            "this job already found a match; inspect its persisted history instead of resuming it"
                .to_string(),
        ));
    }
    if !checkpoint.found && checkpoint.matched.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "checkpoint contains match data but is not marked as matched".to_string(),
        ));
    }
    if checkpoint.found && checkpoint.next_index == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "a matched checkpoint must have completed at least one candidate".to_string(),
        ));
    }
    Ok(None)
}

fn expand_job_candidates(request: &JobSearchRequest) -> Result<Vec<String>, (StatusCode, String)> {
    if request.rules.is_empty() {
        if request.max_candidates.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "max_candidates is only valid when mutation rules are supplied".to_string(),
            ));
        }
        return Ok(request.candidates.clone());
    }
    if request.rules.len() > hashcrypt_rs::mutations::RULES.len() {
        return Err((
            StatusCode::BAD_REQUEST,
            "too many mutation rules were supplied".to_string(),
        ));
    }
    if request.candidates.is_empty() || request.candidates.len() > API_V1_MUTATION_MAX_WORDS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("mutation jobs require between 1 and {API_V1_MUTATION_MAX_WORDS} input words"),
        ));
    }
    let input_bytes = request.candidates.iter().try_fold(0usize, |total, word| {
        if word.len() > API_V1_MUTATION_MAX_WORD_BYTES {
            return Err((StatusCode::BAD_REQUEST,
                format!("each mutation input word must not exceed {API_V1_MUTATION_MAX_WORD_BYTES} UTF-8 bytes")));
        }
        total.checked_add(word.len()).ok_or_else(|| (
            StatusCode::PAYLOAD_TOO_LARGE, "mutation input size overflow".to_string(),
        ))
    })?;
    if input_bytes > API_V1_MUTATION_MAX_INPUT_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("mutation input data must not exceed {API_V1_MUTATION_MAX_INPUT_BYTES} bytes"),
        ));
    }
    let max_candidates = request
        .max_candidates
        .unwrap_or(API_V1_MUTATION_MAX_CANDIDATES);
    if !(1..=API_V1_MUTATION_MAX_CANDIDATES).contains(&max_candidates) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("max_candidates must be between 1 and {API_V1_MUTATION_MAX_CANDIDATES}"),
        ));
    }
    let candidates = hashcrypt_rs::mutations::mutate_candidates(
        request.candidates.iter(),
        &request.rules,
        max_candidates,
    )
    .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    if candidates.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "mutation expansion produced no usable candidates".to_string(),
        ));
    }
    let output_bytes = candidates.iter().try_fold(0usize, |total, candidate| {
        total.checked_add(candidate.len()).ok_or_else(|| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "mutation output size overflow".to_string(),
            )
        })
    })?;
    if output_bytes > API_V1_MUTATION_MAX_OUTPUT_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE,
            format!("expanded candidates exceed the {API_V1_MUTATION_MAX_OUTPUT_BYTES}-byte job mutation limit")));
    }
    Ok(candidates)
}

fn validate_job_request(request: &JobSearchRequest) -> Result<(), (StatusCode, String)> {
    if request.candidates.is_empty() || request.candidates.len() > 250_000 {
        return Err((
            StatusCode::BAD_REQUEST,
            "candidates must contain between 1 and 250,000 entries".to_string(),
        ));
    }
    if request
        .candidates
        .iter()
        .any(|candidate| candidate.len() > 4096)
        || request
            .candidates
            .iter()
            .map(|candidate| candidate.len())
            .sum::<usize>()
            > 64 * 1024 * 1024
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "candidate data exceeds the 64 MiB job limit or a candidate exceeds 4 KiB".to_string(),
        ));
    }
    let algorithm = canonical_job_algorithm(&request.algorithm)?;
    let salted = algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass");
    if let Some(salt) = request.salt.as_deref() {
        if salt.is_empty() || salt.len() > 1024 {
            return Err((
                StatusCode::BAD_REQUEST,
                "salt must contain between 1 and 1,024 bytes".to_string(),
            ));
        }
        if !salted {
            return Err((
                StatusCode::BAD_REQUEST,
                "salt is only valid for salted formats".to_string(),
            ));
        }
    } else if salted {
        return Err((
            StatusCode::BAD_REQUEST,
            "salt is required for this format".to_string(),
        ));
    }
    let target_valid = match algorithm.as_str() {
        "bcrypt" => hashcrypt_rs::validate_bcrypt_target(&request.target).map(|_| ()),
        "md5crypt" => hashcrypt_rs::validate_md5crypt_target(&request.target),
        "sha256crypt" => hashcrypt_rs::validate_sha256crypt_target(&request.target).map(|_| ()),
        "sha512crypt" => hashcrypt_rs::validate_sha512crypt_target(&request.target).map(|_| ()),
        "phpass" => hashcrypt_rs::validate_phpass_target(&request.target).map(|_| ()),
        "lm" => hashcrypt_rs::validate_lm_target(&request.target),
        _ if hashcrypt_rs::ENCODED_FORMATS.contains(&algorithm.as_str()) => {
            hashcrypt_rs::validate_encoded_target(&algorithm, &request.target)
        }
        _ if salted => {
            let base = algorithm
                .strip_suffix("_pass_salt")
                .or_else(|| algorithm.strip_suffix("_salt_pass"))
                .unwrap_or("");
            hashcrypt_rs::expected_hex_len(base)
                .and_then(|length| {
                    if request.target.len() == length
                        && request.target.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        Ok(length)
                    } else {
                        Err(anyhow::anyhow!(
                            "target must contain {length} hexadecimal characters"
                        ))
                    }
                })
                .map(|_| ())
        }
        _ => hashcrypt_rs::expected_hex_len(&algorithm)
            .and_then(|length| {
                if request.target.len() == length
                    && request.target.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    Ok(length)
                } else {
                    Err(anyhow::anyhow!(
                        "target must contain {length} hexadecimal characters"
                    ))
                }
            })
            .map(|_| ()),
    };
    target_valid.map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    if algorithm == "bcrypt" && request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES {
        return Err((
            StatusCode::BAD_REQUEST,
            "bcrypt jobs are limited to 128 candidates".to_string(),
        ));
    }
    if matches!(
        algorithm.as_str(),
        "md5crypt" | "sha256crypt" | "sha512crypt" | "phpass" | "lm"
    ) && request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "adaptive jobs are limited to 128 candidates".to_string(),
        ));
    }
    if hashcrypt_rs::ENCODED_FORMATS.contains(&algorithm.as_str())
        && request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "encoded-format jobs are limited to 128 candidates".to_string(),
        ));
    }
    Ok(())
}

fn verify_hashlist_targets(
    targets: &[hashcrypt_rs::HashTarget],
    candidate_count: usize,
) -> Result<(), (StatusCode, String)> {
    if targets.is_empty() || targets.len() > 100_000 {
        return Err((
            StatusCode::BAD_REQUEST,
            "hashlist must contain between 1 and 100,000 unique targets".to_string(),
        ));
    }
    let has_salted = targets.iter().any(|item| {
        item.algorithm.ends_with("_pass_salt") || item.algorithm.ends_with("_salt_pass")
    });
    let has_adaptive = targets
        .iter()
        .any(|item| hashcrypt_rs::ADAPTIVE_FORMATS.contains(&item.algorithm.as_str()));
    let has_encoded = targets
        .iter()
        .any(|item| hashcrypt_rs::ENCODED_FORMATS.contains(&item.algorithm.as_str()));
    if has_salted && targets.len() > 128 {
        return Err((
            StatusCode::BAD_REQUEST,
            "salted hashlist searches are limited to 128 targets".to_string(),
        ));
    }
    if has_adaptive
        && (targets.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            || candidate_count > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "adaptive hashlist searches are limited to 128 targets and candidates".to_string(),
        ));
    }
    if has_encoded
        && (targets.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            || candidate_count > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "encoded-format hashlist searches are limited to 128 targets and candidates"
                .to_string(),
        ));
    }
    Ok(())
}

fn parse_candidate_wordlist(content: &str) -> Result<Vec<String>, (StatusCode, String)> {
    if content.len() > WORDLIST_MAX_BYTES || content.contains('\0') {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "candidate wordlist exceeds its size limit or contains binary data".to_string(),
        ));
    }
    let mut candidates = Vec::new();
    let mut total_bytes = 0usize;
    for line in content.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if line.len() > WORDLIST_MAX_ENTRY_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "each candidate must be 4 KiB or smaller".to_string(),
            ));
        }
        total_bytes = total_bytes.saturating_add(line.len());
        if total_bytes > 64 * 1024 * 1024 || candidates.len() >= WORDLIST_MAX_ENTRIES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "candidate wordlist exceeds the 250,000-entry or 64 MiB job limit".to_string(),
            ));
        }
        candidates.push(line.to_string());
    }
    if candidates.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "candidate wordlist contains no usable entries".to_string(),
        ));
    }
    Ok(candidates)
}

fn load_saved_wordlist_content(root: &FsPath, id: &str) -> Result<String, (StatusCode, String)> {
    if !valid_wordlist_id(id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid saved wordlist identifier".to_string(),
        ));
    }
    let normalized = id.to_ascii_lowercase();
    let read_validated = |path: &FsPath| -> Result<String, (StatusCode, String)> {
        let metadata = fs::symlink_metadata(path).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist could not be read".to_string(),
            )
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err((
                StatusCode::NOT_FOUND,
                "saved wordlist was not found".to_string(),
            ));
        }
        if metadata.len() > WORDLIST_MAX_BYTES as u64 {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "saved wordlist exceeds the 10 MiB size limit".to_string(),
            ));
        }
        let raw = fs::read_to_string(path).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "saved wordlist is not valid UTF-8".to_string(),
            )
        })?;
        let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw).to_string();
        wordlist_entries(&content).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
        Ok(content)
    };

    // Match the shared Python/Rust storage layout (`wordlist-{id}.txt` + `.json`) first.
    let current_path = root.join(format!("wordlist-{normalized}.txt"));
    if fs::symlink_metadata(&current_path).is_ok() {
        if let Ok(Some(_)) = python_wordlist_metadata_name(root, &normalized) {
            return read_validated(&current_path);
        }
    }

    let prefix = format!("wordlist-{normalized}-");
    let entries = fs::read_dir(root).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist storage is unavailable".to_string(),
        )
    })?;
    for entry in entries.flatten() {
        let filename = match entry.file_name().into_string() {
            Ok(value) => value,
            Err(_) => continue,
        };
        if !filename.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                continue;
            }
        } else {
            continue;
        }
        return read_validated(&path);
    }
    Err((
        StatusCode::NOT_FOUND,
        "saved wordlist was not found".to_string(),
    ))
}

fn verify_job_candidate(
    algorithm: &str,
    target: &str,
    salt: Option<&str>,
    candidate: &str,
) -> Result<Option<hashcrypt_rs::HashMatch>, String> {
    let found = if algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass") {
        hashcrypt_rs::search_salted_wordlist(
            algorithm,
            target,
            salt.ok_or_else(|| "salt is required".to_string())?,
            &[candidate.to_string()],
        )
    } else {
        match algorithm {
            "bcrypt" => hashcrypt_rs::search_bcrypt_wordlist(target, &[candidate.to_string()]),
            "md5crypt" => hashcrypt_rs::search_md5crypt_wordlist(target, &[candidate.to_string()]),
            "sha512crypt" => {
                hashcrypt_rs::search_sha512crypt_wordlist(target, &[candidate.to_string()])
            }
            "phpass" => hashcrypt_rs::search_phpass_wordlist(target, &[candidate.to_string()]),
            "lm" => hashcrypt_rs::search_lm_wordlist(target, &[candidate.to_string()]),
            _ => hashcrypt_rs::search_hashlist(
                &[hashcrypt_rs::HashTarget {
                    algorithm: algorithm.to_string(),
                    target: target.to_string(),
                }],
                &[candidate.to_string()],
            ),
        }
    }
    .map_err(|error| error.to_string())?;
    Ok(found.matches.into_iter().next())
}

async fn run_job(id: String) {
    let started = Instant::now();
    let mut last_persisted = Instant::now();
    loop {
        let next = {
            let mut store = job_store().lock().await;
            let Some(job) = store.get_mut(&id) else {
                return;
            };
            match job.status {
                JobStatus::Paused => None,
                JobStatus::Interrupted
                | JobStatus::Cancelled
                | JobStatus::Completed
                | JobStatus::Failed => return,
                JobStatus::Queued | JobStatus::Running => {
                    if job.next_index >= job.candidates.len()
                        || (!job.targets.is_empty() && job.pending_targets.is_empty())
                    {
                        job.status = JobStatus::Completed;
                        job.persistence_pending = true;
                        let snapshot = job.clone();
                        drop(store);
                        if persist_job_snapshot(id.clone(), snapshot).await.is_err() {
                            if let Some(current) = job_store().lock().await.get_mut(&id) {
                                current.persistence_pending = false;
                            }
                        }
                        return;
                    }
                    job.status = JobStatus::Running;
                    job.in_flight = true;
                    Some((
                        job.algorithm.clone(),
                        job.target.clone(),
                        job.salt.clone(),
                        job.candidates[job.next_index].clone(),
                        job.next_index,
                        Arc::clone(&job.pending_targets),
                        job.targets.is_empty(),
                    ))
                }
            }
        };
        let Some((algorithm, target, salt, candidate, index, pending_targets, single_target)) =
            next
        else {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            continue;
        };
        let candidate_started = Instant::now();
        let verification = tokio::task::spawn_blocking(move || {
            if single_target {
                verify_job_candidate(&algorithm, &target, salt.as_deref(), &candidate)
                    .map(|found| found.into_iter().collect::<Vec<_>>())
            } else {
                hashcrypt_rs::search_hashlist(pending_targets.as_slice(), &[candidate])
                    .map(|result| result.matches)
                    .map_err(|error| error.to_string())
            }
        })
        .await
        .map_err(|error| error.to_string())
        .and_then(|result| result);

        let (snapshot, should_persist, finished) = {
            let mut store = job_store().lock().await;
            let Some(job) = store.get_mut(&id) else {
                return;
            };
            job.in_flight = false;
            job.elapsed_sec += candidate_started.elapsed().as_secs_f64();
            if job.status == JobStatus::Cancelled {
                let snapshot = job.clone();
                (snapshot, true, true)
            } else {
                match verification {
                    Ok(found) => {
                        job.attempts += 1;
                        job.next_index = index + 1;
                        if job.targets.is_empty() {
                            if let Some(mut item) = found.into_iter().next() {
                                item.candidate_index = index;
                                job.matched = Some(item);
                                job.status = JobStatus::Completed;
                                job.persistence_pending = true;
                            }
                        } else {
                            if !found.is_empty() {
                                let mut found_keys = std::collections::HashSet::new();
                                for mut item in found {
                                    item.candidate_index = index;
                                    found_keys
                                        .insert((item.algorithm.clone(), item.target.clone()));
                                    job.matches.push(item);
                                }
                                job.pending_targets = Arc::new(
                                    job.pending_targets
                                        .iter()
                                        .filter(|item| {
                                            !found_keys.contains(&(
                                                item.algorithm.clone(),
                                                item.target.clone(),
                                            ))
                                        })
                                        .cloned()
                                        .collect(),
                                );
                            }
                            if job.pending_targets.is_empty() {
                                job.status = JobStatus::Completed;
                                job.persistence_pending = true;
                            }
                        }
                        if job.next_index >= job.candidates.len() {
                            job.status = JobStatus::Completed;
                            job.persistence_pending = true;
                        }
                    }
                    Err(error) => {
                        job.error = Some(error);
                        job.status = JobStatus::Failed;
                        job.persistence_pending = true;
                    }
                }
                let finished = matches!(job.status, JobStatus::Completed | JobStatus::Failed);
                let snapshot = job.clone();
                let should_persist = finished
                    || snapshot.status == JobStatus::Paused
                    || last_persisted.elapsed() >= Duration::from_secs(2);
                (snapshot, should_persist, finished)
            }
        };
        if should_persist {
            if persist_job_snapshot(id.clone(), snapshot).await.is_err() {
                let failed_snapshot = {
                    let mut store = job_store().lock().await;
                    let Some(job) = store.get_mut(&id) else {
                        return;
                    };
                    job.status = JobStatus::Failed;
                    job.persistence_pending = true;
                    job.error = Some("checkpoint persistence failed".to_string());
                    job.clone()
                };
                // Retry once after exposing the persistence failure in the
                // live job state; clear persistence_pending if retry also fails
                // so History Clear is never permanently deadlocked.
                if persist_job_snapshot(id.clone(), failed_snapshot)
                    .await
                    .is_err()
                {
                    if let Some(current) = job_store().lock().await.get_mut(&id) {
                        current.persistence_pending = false;
                    }
                }
                return;
            }
            last_persisted = Instant::now();
        }
        if finished {
            return;
        }
        if started.elapsed().as_secs() > 3600 {
            let snapshot = {
                let mut store = job_store().lock().await;
                let Some(job) = store.get_mut(&id) else {
                    return;
                };
                job.error = Some("job exceeded the one-hour execution ceiling".to_string());
                job.status = JobStatus::Failed;
                job.persistence_pending = true;
                job.clone()
            };
            if persist_job_snapshot(id.clone(), snapshot).await.is_err() {
                let failed_snapshot = {
                    let mut store = job_store().lock().await;
                    let Some(job) = store.get_mut(&id) else {
                        return;
                    };
                    job.status = JobStatus::Failed;
                    job.persistence_pending = true;
                    job.error = Some("checkpoint persistence failed".to_string());
                    job.clone()
                };
                if persist_job_snapshot(id.clone(), failed_snapshot)
                    .await
                    .is_err()
                {
                    if let Some(current) = job_store().lock().await.get_mut(&id) {
                        current.persistence_pending = false;
                    }
                }
            }
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_job(
    algorithm: String,
    target: String,
    salt: Option<String>,
    candidates: Vec<String>,
    next_index: usize,
    attempts: usize,
    matched: Option<hashcrypt_rs::HashMatch>,
    targets: Vec<hashcrypt_rs::HashTarget>,
    matches: Vec<hashcrypt_rs::HashMatch>,
) -> Result<JobCreatedResponse, (StatusCode, String)> {
    // Share a lifecycle gate with history clearing. The gate is held until the
    // initial durable snapshot is committed and the worker is registered.
    let _lifecycle_guard = job_lifecycle_lock().lock().await;
    let epoch_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
        .as_nanos();
    let sequence = NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed);
    let id = format!("hc-{epoch_nanos}-{sequence}");
    let total_candidates = candidates.len();
    let target_count = if targets.is_empty() {
        None
    } else {
        Some(targets.len())
    };
    let all_hashlist_targets_matched = !targets.is_empty() && matches.len() == targets.len();
    let status =
        if matched.is_some() || all_hashlist_targets_matched || next_index >= total_candidates {
            JobStatus::Completed
        } else {
            JobStatus::Queued
        };
    let mut store = job_store().lock().await;
    if store.len() >= 1000 {
        store.retain(|_, job| {
            job.persistence_pending
                || matches!(
                    job.status,
                    JobStatus::Queued | JobStatus::Running | JobStatus::Paused
                )
        });
    }
    if store.len() >= 1000 {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "job capacity reached; cancel or wait for existing jobs to finish".to_string(),
        ));
    }
    let fingerprint = candidate_fingerprint(&candidates).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not fingerprint candidates".to_string(),
        )
    })?;
    let record = JobRecord {
        algorithm,
        target,
        salt,
        candidates,
        candidate_fingerprint: fingerprint,
        next_index,
        attempts,
        elapsed_sec: 0.0,
        started_at: Instant::now(),
        attempts_at_start: attempts,
        matched,
        pending_targets: Arc::new(
            targets
                .iter()
                .filter(|target| {
                    !matches.iter().any(|item| {
                        item.algorithm == target.algorithm && item.target == target.target
                    })
                })
                .cloned()
                .collect(),
        ),
        targets,
        matches,
        status,
        persistence_pending: status == JobStatus::Completed,
        in_flight: false,
        error: None,
    };
    store.insert(id.clone(), record.clone());
    drop(store);
    if persist_job_snapshot(id.clone(), record).await.is_err() {
        job_store().lock().await.remove(&id);
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "could not persist job snapshot".to_string(),
        ));
    }
    if status == JobStatus::Queued {
        tokio::spawn(run_job(id.clone()));
    }
    Ok(JobCreatedResponse {
        id,
        status,
        total_candidates,
        target_count,
    })
}

async fn create_job(
    Json(request): Json<JobSearchRequest>,
) -> Result<Json<JobCreatedResponse>, (StatusCode, String)> {
    let candidates = expand_job_candidates(&request)?;
    let prepared = JobSearchRequest {
        algorithm: request.algorithm.clone(),
        target: request.target.clone(),
        salt: request.salt.clone(),
        candidates: candidates.clone(),
        rules: Vec::new(),
        max_candidates: None,
    };
    validate_job_request(&prepared)?;
    let algorithm = canonical_job_algorithm(&prepared.algorithm)?;
    let response = insert_job(
        algorithm,
        prepared.target,
        prepared.salt,
        candidates,
        0,
        0,
        None,
        Vec::new(),
        Vec::new(),
    )
    .await?;
    Ok(Json(response))
}

async fn job_status(
    Path(id): Path<String>,
) -> Result<Json<JobStatusResponse>, (StatusCode, String)> {
    {
        let store = job_store().lock().await;
        if let Some(job) = store.get(&id) {
            let (elapsed_seconds, rate_per_second, eta_seconds) = live_job_metrics(job);
            return Ok(Json(JobStatusResponse {
                id,
                status: job.status,
                algorithm: job.algorithm.clone(),
                next_index: job.next_index,
                total_candidates: job.candidates.len(),
                attempts: job.attempts,
                matched: job.matched.is_some() || !job.matches.is_empty(),
                matched_candidate: job
                    .matched
                    .as_ref()
                    .map(|item| item.candidate.clone())
                    .or_else(|| job.matches.first().map(|item| item.candidate.clone())),
                target_count: job_target_count(job),
                matched_count: job_match_count(job),
                elapsed_seconds: Some(elapsed_seconds),
                rate_per_second,
                eta_seconds,
                error: job.error.clone(),
            }));
        }
    }

    let row = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        crate::db::get_job_history(&connection, &id).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "job not found".to_string()))?;

    let status = match row.status.as_str() {
        "queued" | "running" | "paused" | "interrupted" => JobStatus::Interrupted,
        "completed" => JobStatus::Completed,
        "cancelled" => JobStatus::Cancelled,
        "failed" => JobStatus::Failed,
        _ => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored job has an unknown status".to_string(),
            ))
        }
    };
    let (target_count, matched_count) =
        persisted_job_target_counts(&row.algorithm, &row.checkpoint_json, row.matched);
    Ok(Json(JobStatusResponse {
        id: row.id,
        status,
        algorithm: row.algorithm,
        next_index: row.next_index.max(0) as usize,
        total_candidates: row.total_candidates.max(0) as usize,
        attempts: row.attempts.max(0) as usize,
        matched: row.matched,
        matched_candidate: None,
        target_count,
        matched_count,
        elapsed_seconds: None,
        rate_per_second: None,
        eta_seconds: None,
        error: row.error,
    }))
}

async fn control_job(
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<JobStatusResponse>, (StatusCode, String)> {
    let mut store = job_store().lock().await;
    if !store.contains_key(&id) {
        drop(store);
        let persisted = tokio::task::spawn_blocking(move || {
            let connection = crate::db::open(None).map_err(|_| ())?;
            crate::db::get_job_history(&connection, &id).map_err(|_| ())
        })
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "job storage is temporarily unavailable".to_string(),
            )
        })?
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "job storage is temporarily unavailable".to_string(),
            )
        })?;
        return if persisted.is_some() {
            Err((StatusCode::CONFLICT,
                "job is not active in this server process; load its checkpoint and resume with the exact original ordered candidate list".to_string()))
        } else {
            Err((StatusCode::NOT_FOUND, "job not found".to_string()))
        };
    }
    let job = store.get_mut(&id).expect("job existence checked above");
    match action.as_str() {
        "pause" if job.status == JobStatus::Running || job.status == JobStatus::Queued => {
            job.status = JobStatus::Paused
        }
        "resume" if job.status == JobStatus::Paused => job.status = JobStatus::Running,
        "cancel"
            if matches!(
                job.status,
                JobStatus::Queued | JobStatus::Running | JobStatus::Paused
            ) =>
        {
            job.status = JobStatus::Cancelled;
            job.persistence_pending = true;
        }
        _ => {
            return Err((
                StatusCode::CONFLICT,
                format!("cannot {} a {:?} job", action, job.status),
            ))
        }
    }
    let snapshot = job.clone();
    let (elapsed_seconds, rate_per_second, eta_seconds) = live_job_metrics(job);
    let response = JobStatusResponse {
        id: id.clone(),
        status: job.status,
        algorithm: job.algorithm.clone(),
        next_index: job.next_index,
        total_candidates: job.candidates.len(),
        attempts: job.attempts,
        matched: job.matched.is_some() || !job.matches.is_empty(),
        matched_candidate: job
            .matched
            .as_ref()
            .map(|item| item.candidate.clone())
            .or_else(|| job.matches.first().map(|item| item.candidate.clone())),
        target_count: job_target_count(job),
        matched_count: job_match_count(job),
        elapsed_seconds: Some(elapsed_seconds),
        rate_per_second,
        eta_seconds,
        error: job.error.clone(),
    };
    drop(store);
    persist_job_snapshot(id, snapshot).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "could not persist job state".to_string(),
        )
    })?;
    Ok(Json(response))
}

async fn job_checkpoint(
    Path(id): Path<String>,
) -> Result<Json<JobCheckpoint>, (StatusCode, String)> {
    // The checkpoint endpoint is also the durability boundary for callers
    // that may stop or restart the server immediately after reading it. A live
    // job can finish its in-flight candidate after the pause response, so the
    // in-memory checkpoint may be ahead of the last committed SQLite snapshot.
    // Flush the authoritative latest state, then return the persisted snapshot
    // below rather than advertising progress that a process restart could lose.
    let live_snapshot = loop {
        let snapshot = {
            let store = job_store().lock().await;
            store.get(&id).cloned()
        };
        match snapshot {
            Some(snapshot) if snapshot.in_flight && snapshot.status == JobStatus::Paused => {
                // Pause changes the visible state immediately, but the worker may
                // still be completing one blocking verification. Do not return a
                // restart checkpoint until that candidate has been accounted for.
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            other => break other,
        }
    };
    if let Some(snapshot) = live_snapshot {
        persist_job_snapshot(id.clone(), snapshot)
            .await
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "could not persist job checkpoint".to_string(),
                )
            })?;
    }
    let row = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|_| ())?;
        crate::db::get_job_history(&connection, &id).map_err(|_| ())
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "job checkpoint storage is temporarily unavailable".to_string(),
        )
    })?
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "job checkpoint storage is temporarily unavailable".to_string(),
        )
    })?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "job not found".to_string()))?;
    let checkpoint = serde_json::from_str::<JobCheckpoint>(&row.checkpoint_json).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored checkpoint is invalid: unreadable snapshot".to_string(),
        )
    })?;
    Ok(Json(checkpoint))
}

async fn resume_job(
    Json(request): Json<ResumeJobRequest>,
) -> Result<Json<JobCreatedResponse>, (StatusCode, String)> {
    let checkpoint = request.checkpoint;
    let hashlist_data = validate_checkpoint(&checkpoint, &request.candidates)?;
    if let Some(data) = hashlist_data {
        let matches = data
            .matches
            .iter()
            .map(|item| hashcrypt_rs::HashMatch {
                algorithm: item.algorithm.clone(),
                target: item.target.clone(),
                candidate: request.candidates[item.candidate_index].clone(),
                candidate_index: item.candidate_index,
            })
            .collect::<Vec<_>>();
        let response = insert_job(
            "hashlist".to_string(),
            "hashlist".to_string(),
            None,
            request.candidates,
            checkpoint.next_index,
            checkpoint.attempts,
            None,
            data.targets,
            matches,
        )
        .await?;
        return Ok(Json(response));
    }
    let job_request = JobSearchRequest {
        algorithm: checkpoint.algorithm.clone(),
        target: checkpoint.target.clone(),
        salt: checkpoint.salt.clone(),
        candidates: request.candidates,
        rules: Vec::new(),
        max_candidates: None,
    };
    validate_job_request(&job_request)?;
    let algorithm = canonical_job_algorithm(&checkpoint.algorithm)?;
    if let Some(item) = &checkpoint.matched {
        if item.candidate_index >= checkpoint.next_index
            || checkpoint.next_index != item.candidate_index + 1
            || item.algorithm != algorithm
            || item.target != checkpoint.target
            || job_request.candidates.get(item.candidate_index) != Some(&item.candidate)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "checkpoint match metadata is inconsistent with the supplied candidates"
                    .to_string(),
            ));
        }
        let verified = verify_job_candidate(
            &algorithm,
            &checkpoint.target,
            checkpoint.salt.as_deref(),
            &item.candidate,
        )
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
        if verified.is_none() {
            return Err((
                StatusCode::BAD_REQUEST,
                "checkpoint match does not verify against the target".to_string(),
            ));
        }
    }
    let response = insert_job(
        algorithm,
        checkpoint.target,
        checkpoint.salt,
        job_request.candidates,
        checkpoint.next_index,
        checkpoint.attempts,
        checkpoint.matched,
        Vec::new(),
        Vec::new(),
    )
    .await?;
    Ok(Json(response))
}

fn versioned_job_error(error: (StatusCode, String)) -> (StatusCode, Json<ApiV1Error>) {
    (
        error.0,
        Json(ApiV1Error {
            api_version: API_VERSION,
            error: error.1,
        }),
    )
}

async fn api_v1_list_jobs() -> Result<Json<V1JobsResponse>, (StatusCode, Json<ApiV1Error>)> {
    list_persisted_jobs_v1().await.map_err(versioned_job_error)
}

fn parse_include_plaintext(value: Option<&str>) -> Result<bool, (StatusCode, Json<ApiV1Error>)> {
    match value {
        None | Some("false") | Some("0") => Ok(false),
        Some("true") | Some("1") => Ok(true),
        _ => Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "include_plaintext must be true or false",
        )),
    }
}

async fn api_v1_history_unlock(
    Json(request): Json<HistoryUnlockRequest>,
) -> Result<(HeaderMap, Json<HistoryUnlockResponse>), (StatusCode, Json<ApiV1Error>)> {
    if request.passphrase.len() > 1024 {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "history passphrase is too long",
        ));
    }
    hashcrypt_rs::crypto::validate_passphrase(&request.passphrase).map_err(|_| {
        api_v1_error(
            StatusCode::BAD_REQUEST,
            "history passphrase must contain at least 12 characters",
        )
    })?;
    let passphrase = request.passphrase;
    let check_passphrase = passphrase.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        crate::db::verify_encryption_passphrase(&connection, &check_passphrase)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| api_v1_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    if verified.is_err() {
        return Err(api_v1_error(
            StatusCode::UNAUTHORIZED,
            "history passphrase is incorrect or encrypted audit data is damaged",
        ));
    }
    let session_token = create_history_unlock_session(passphrase)
        .await
        .map_err(versioned_job_error)?;
    Ok((
        no_store_headers(),
        Json(HistoryUnlockResponse {
            api_version: API_VERSION,
            backend: "rust",
            unlocked: true,
            session_token,
            expires_in_seconds: HISTORY_UNLOCK_TTL.as_secs(),
        }),
    ))
}

async fn api_v1_history_lock(
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<HistoryLockResponse>), (StatusCode, Json<ApiV1Error>)> {
    let token = headers
        .get("x-hashcrypt-unlock-token")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            api_v1_error(
                StatusCode::BAD_REQUEST,
                "history unlock token header is required",
            )
        })?;
    if !revoke_history_unlock_session(token).await {
        return Err(api_v1_error(
            StatusCode::UNAUTHORIZED,
            "history unlock session is missing or expired",
        ));
    }
    Ok((
        no_store_headers(),
        Json(HistoryLockResponse {
            api_version: API_VERSION,
            backend: "rust",
            locked: true,
        }),
    ))
}

async fn api_v1_clear_history(
) -> Result<(HeaderMap, Json<V1HistoryClearResponse>), (StatusCode, Json<ApiV1Error>)> {
    // Serialize the active-job check and SQLite clear with job creation. Without
    // this guard, a new job can register after the check but before its audit row
    // is deleted, losing the row for a job that has just started.
    let _lifecycle_guard = job_lifecycle_lock().lock().await;
    let active = {
        let jobs = job_store().lock().await;
        has_active_jobs(&jobs)
    };
    if active {
        return Err(api_v1_error(
            StatusCode::CONFLICT,
            "cannot clear audit history while an audit is active",
        ));
    }

    let (sessions_deleted, wordlists_deleted) = tokio::task::spawn_blocking(|| {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        crate::db::clear_history(&connection).map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit history clear failed",
        )
    })?
    .map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit history could not be cleared",
        )
    })?;

    Ok((
        no_store_headers(),
        Json(V1HistoryClearResponse {
            api_version: API_VERSION,
            backend: "rust",
            sessions_deleted,
            wordlists_deleted,
        }),
    ))
}

async fn api_v1_reports(
    Query(query): Query<V1ReportsQuery>,
) -> Result<(HeaderMap, Json<V1ReportsResponse>), (StatusCode, Json<ApiV1Error>)> {
    let days = query.days.unwrap_or(30);
    if !matches!(days, 7 | 30 | 90) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "report period must be 7, 30, or 90 days",
        ));
    }
    let report = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|_| ())?;
        crate::db::reports(&connection, days).map_err(|_| ())
    })
    .await
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit reports are temporarily unavailable",
        )
    })?
    .map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit reports are temporarily unavailable",
        )
    })?;
    Ok((
        no_store_headers(),
        Json(V1ReportsResponse {
            api_version: API_VERSION,
            backend: "rust",
            report,
        }),
    ))
}

fn normalize_v1_history_filters(
    query: &V1HistoryQuery,
) -> Result<NormalizedV1HistoryFilters, (StatusCode, Json<ApiV1Error>)> {
    if query.algo.as_ref().is_some_and(|value| value.len() > 64) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "algorithm filter is too long",
        ));
    }
    let algorithm =
        match query
            .algo
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("all"))
        {
            Some(value) => Some(normalize_algorithm(value).map_err(|_| {
                api_v1_error(StatusCode::BAD_REQUEST, "unsupported algorithm filter")
            })?),
            None => None,
        };
    let status = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => None,
        Some(value) if value.eq_ignore_ascii_case("all") => None,
        Some(value) if value.eq_ignore_ascii_case("recovered") => Some("recovered"),
        Some(value) if value.eq_ignore_ascii_case("failed") => Some("failed"),
        _ => {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                "status must be all, recovered, or failed",
            ))
        }
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if search
        .as_ref()
        .is_some_and(|value| value.chars().count() > 128)
    {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "hash search must be 128 characters or fewer",
        ));
    }
    let normalize_date = |value: Option<&str>,
                          label: &str|
     -> Result<Option<String>, (StatusCode, Json<ApiV1Error>)> {
        let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        utc_time::parse_ymd_to_days(value).map_err(|_| {
            api_v1_error(
                StatusCode::BAD_REQUEST,
                format!("{label} date must use YYYY-MM-DD"),
            )
        })?;
        Ok(Some(value.to_string()))
    };
    let from = normalize_date(query.from.as_deref(), "from")?;
    let to = normalize_date(query.to.as_deref(), "to")?;
    if let (Some(from), Some(to)) = (from.as_deref(), to.as_deref()) {
        if from > to {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                "from date must not be later than to date",
            ));
        }
    }
    Ok(NormalizedV1HistoryFilters {
        algorithm,
        status,
        query: search,
        from,
        to,
    })
}

async fn api_v1_history(
    headers: HeaderMap,
    Query(query): Query<V1HistoryQuery>,
) -> Result<(HeaderMap, Json<V1HistoryResponse>), (StatusCode, Json<ApiV1Error>)> {
    let limit = query.limit.unwrap_or(25);
    if !(1..=100).contains(&limit) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "history limit must be between 1 and 100",
        ));
    }
    let offset = query.offset.unwrap_or(0);
    if offset > 1_000_000 {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "history offset must be between 0 and 1000000",
        ));
    }
    let normalized_filters = normalize_v1_history_filters(&query)?;
    let include_plaintext = parse_include_plaintext(query.include_plaintext.as_deref())?;
    let passphrase = history_passphrase_for_request(&headers, include_plaintext).await?;
    let result = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        let filters = crate::db::HistoryFilters {
            algorithm: normalized_filters.algorithm,
            status: normalized_filters.status,
            query: normalized_filters.query.as_deref(),
            date_from: normalized_filters.from.as_deref(),
            date_to: normalized_filters.to.as_deref(),
            offset,
        };
        let rows = if let Some(passphrase) = passphrase.as_deref() {
            crate::db::history_decrypted_filtered(&connection, Some(limit), filters, passphrase)
        } else {
            crate::db::history_filtered(&connection, Some(limit), filters)
        }
        .map_err(|error| error.to_string())?;
        let stats = crate::db::stats(&connection).map_err(|error| error.to_string())?;
        let history = rows
            .into_iter()
            .map(|row| V1AuditHistoryRow {
                id: row.id,
                ts_utc: row.ts_utc,
                hash_algo: row.hash_algo,
                target_hash: row.target_hash,
                method: row.method,
                found: row.found,
                plaintext: if include_plaintext {
                    row.plaintext
                } else {
                    None
                },
                plaintext_encrypted: row.plaintext_encrypted,
                attempts: row.attempts,
                total_candidates: row.total_candidates,
                elapsed_sec: row.elapsed_sec,
                rate_hps: row.rate_hps,
                workers: row.workers,
                engine: row.engine,
            })
            .collect();
        Ok::<_, String>((history, stats))
    })
    .await
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit history request failed",
        )
    })?;
    let (history, stats) = result.map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit history is temporarily unavailable",
        )
    })?;
    Ok((
        no_store_headers(),
        Json(V1HistoryResponse {
            api_version: API_VERSION,
            backend: "rust",
            limit,
            offset,
            stats,
            history,
        }),
    ))
}

async fn api_v1_export_history(
    headers: HeaderMap,
    Query(query): Query<V1HistoryQuery>,
) -> Result<(HeaderMap, Json<V1HistoryExportResponse>), (StatusCode, Json<ApiV1Error>)> {
    let limit = query.limit.unwrap_or(1000);
    if !(1..=1000).contains(&limit) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "history export limit must be between 1 and 1000",
        ));
    }
    let normalized_filters = normalize_v1_history_filters(&query)?;
    let include_plaintext = parse_include_plaintext(query.include_plaintext.as_deref())?;
    let passphrase = history_passphrase_for_request(&headers, include_plaintext).await?;
    let filters = V1HistoryExportFilters {
        algorithm: normalized_filters.algorithm.map(str::to_string),
        status: normalized_filters.status.unwrap_or("all").to_string(),
        query: normalized_filters.query.clone(),
        from: normalized_filters.from.clone(),
        to: normalized_filters.to.clone(),
    };
    let result = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|error| error.to_string())?;
        let rows = if let Some(passphrase) = passphrase.as_deref() {
            crate::db::history_decrypted_filtered(
                &connection,
                Some(limit),
                crate::db::HistoryFilters {
                    algorithm: normalized_filters.algorithm,
                    status: normalized_filters.status,
                    query: normalized_filters.query.as_deref(),
                    date_from: normalized_filters.from.as_deref(),
                    date_to: normalized_filters.to.as_deref(),
                    offset: 0,
                },
                passphrase,
            )
        } else {
            crate::db::history_filtered(
                &connection,
                Some(limit),
                crate::db::HistoryFilters {
                    algorithm: normalized_filters.algorithm,
                    status: normalized_filters.status,
                    query: normalized_filters.query.as_deref(),
                    date_from: normalized_filters.from.as_deref(),
                    date_to: normalized_filters.to.as_deref(),
                    offset: 0,
                },
            )
        }
        .map_err(|error| error.to_string())?;
        Ok::<_, String>(
            rows.into_iter()
                .map(|row| V1AuditHistoryRow {
                    id: row.id,
                    ts_utc: row.ts_utc,
                    hash_algo: row.hash_algo,
                    target_hash: row.target_hash,
                    method: row.method,
                    found: row.found,
                    plaintext: if include_plaintext {
                        row.plaintext
                    } else {
                        None
                    },
                    plaintext_encrypted: row.plaintext_encrypted,
                    attempts: row.attempts,
                    total_candidates: row.total_candidates,
                    elapsed_sec: row.elapsed_sec,
                    rate_hps: row.rate_hps,
                    workers: row.workers,
                    engine: row.engine,
                })
                .collect::<Vec<_>>(),
        )
    })
    .await
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit history export failed",
        )
    })?;
    let history = result.map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit history export is temporarily unavailable",
        )
    })?;
    Ok((
        no_store_headers(),
        Json(V1HistoryExportResponse {
            api_version: API_VERSION,
            backend: "rust",
            exported_at: utc_time::now_utc_rfc3339(),
            count: history.len(),
            filters,
            history,
        }),
    ))
}

async fn api_v1_create_hashlist_job(
    Json(request): Json<HashlistJobRequest>,
) -> Result<Json<V1JobCreatedResponse>, (StatusCode, Json<ApiV1Error>)> {
    if !valid_wordlist_id(&request.hashlist_wordlist_id) || !valid_wordlist_id(&request.wordlist_id)
    {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "hashlist and candidate inputs must use saved wordlist identifiers",
        ));
    }
    if request
        .hashlist_wordlist_id
        .eq_ignore_ascii_case(&request.wordlist_id)
    {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "hashlist and candidate wordlist must be different saved files",
        ));
    }
    if request
        .default_algorithm
        .as_ref()
        .is_some_and(|value| value.len() > 64)
    {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "default_algorithm must be at most 64 characters",
        ));
    }
    let root =
        wordlist_root().map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    let hashlist_content = load_saved_wordlist_content(&root, &request.hashlist_wordlist_id)
        .map_err(|(status, error)| api_v1_error(status, error))?;
    let candidate_content = load_saved_wordlist_content(&root, &request.wordlist_id)
        .map_err(|(status, error)| api_v1_error(status, error))?;
    let candidates = parse_candidate_wordlist(&candidate_content)
        .map_err(|(status, error)| api_v1_error(status, error))?;
    let default_algorithm = request
        .default_algorithm
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let targets = hashcrypt_rs::parse_hashlist(&hashlist_content, default_algorithm)
        .map_err(|error| api_v1_error(StatusCode::BAD_REQUEST, error.to_string()))?;
    verify_hashlist_targets(&targets, candidates.len())
        .map_err(|(status, error)| api_v1_error(status, error))?;
    let job = insert_job(
        "hashlist".to_string(),
        "hashlist".to_string(),
        None,
        candidates,
        0,
        0,
        None,
        targets,
        Vec::new(),
    )
    .await
    .map_err(versioned_job_error)?;
    Ok(Json(V1JobCreatedResponse {
        api_version: API_VERSION,
        backend: "rust",
        job,
    }))
}

async fn api_v1_create_job(
    Json(request): Json<JobSearchRequest>,
) -> Result<Json<V1JobCreatedResponse>, (StatusCode, Json<ApiV1Error>)> {
    let job = create_job(Json(request))
        .await
        .map_err(versioned_job_error)?
        .0;
    Ok(Json(V1JobCreatedResponse {
        api_version: API_VERSION,
        backend: "rust",
        job,
    }))
}

async fn api_v1_job_status(
    Path(id): Path<String>,
) -> Result<Json<V1JobStatusResponse>, (StatusCode, Json<ApiV1Error>)> {
    let job = job_status(Path(id)).await.map_err(versioned_job_error)?.0;
    Ok(Json(V1JobStatusResponse {
        api_version: API_VERSION,
        backend: "rust",
        job,
    }))
}

async fn api_v1_control_job(
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<V1JobStatusResponse>, (StatusCode, Json<ApiV1Error>)> {
    let job = control_job(Path((id, action)))
        .await
        .map_err(versioned_job_error)?
        .0;
    Ok(Json(V1JobStatusResponse {
        api_version: API_VERSION,
        backend: "rust",
        job,
    }))
}

async fn api_v1_job_checkpoint(
    Path(id): Path<String>,
) -> Result<Json<V1JobCheckpointResponse>, (StatusCode, Json<ApiV1Error>)> {
    let checkpoint = job_checkpoint(Path(id))
        .await
        .map_err(versioned_job_error)?
        .0;
    Ok(Json(V1JobCheckpointResponse {
        api_version: API_VERSION,
        backend: "rust",
        checkpoint,
    }))
}

async fn api_v1_discard_job_checkpoint(
    Path(id): Path<String>,
) -> Result<(HeaderMap, Json<V1JobCheckpointDiscardResponse>), (StatusCode, Json<ApiV1Error>)> {
    // Serialize discard with job creation and history clearing. An in-process
    // worker, or a terminal state whose final durable write is still pending,
    // must never lose its checkpoint between a status check and the DB delete.
    let _lifecycle_guard = job_lifecycle_lock().lock().await;
    let active = {
        let store = job_store().lock().await;
        store
            .get(&id)
            .is_some_and(|job| job.persistence_pending || is_active_job_status(job.status))
    };
    if active {
        return Err(api_v1_error(
            StatusCode::CONFLICT,
            "cannot discard a checkpoint while its audit job is active or still being persisted",
        ));
    }

    let discard_id = id.clone();
    let result = tokio::task::spawn_blocking(move || {
        let connection = crate::db::open(None).map_err(|_| ())?;
        crate::db::discard_job_checkpoint(&connection, &discard_id).map_err(|_| ())
    })
    .await
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "job checkpoint discard failed",
        )
    })?;
    let discarded = result.map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "job checkpoint could not be discarded",
        )
    })?;

    if discarded {
        // Terminal in-memory snapshots are safe to remove only after the
        // durable delete succeeds. The separate audit-history row is untouched.
        job_store().lock().await.remove(&id);
    }

    Ok((
        no_store_headers(),
        Json(V1JobCheckpointDiscardResponse {
            api_version: API_VERSION,
            backend: "rust",
            id,
            discarded,
        }),
    ))
}

async fn api_v1_resume_job(
    Json(request): Json<ResumeJobRequest>,
) -> Result<Json<V1JobCreatedResponse>, (StatusCode, Json<ApiV1Error>)> {
    let job = resume_job(Json(request))
        .await
        .map_err(versioned_job_error)?
        .0;
    Ok(Json(V1JobCreatedResponse {
        api_version: API_VERSION,
        backend: "rust",
        job,
    }))
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok", "backend": "rust"}))
}

async fn formats() -> Json<FormatResponse> {
    let mut entries: Vec<FormatEntry> = FORMATS
        .iter()
        .copied()
        .map(|name| {
            let salted = name.ends_with("_pass_salt") || name.ends_with("_salt_pass");
            FormatEntry {
                name,
                label: format_label(name),
                family: format_family(name),
                mode: if salted { "salted" } else { "digest" },
                digest_length: expected_hex_len(name)
                    .expect("registered formats have known lengths"),
                supports_hashing: true,
                identifiable: !salted,
                candidate_search: true,
                supports_hashlist: true,
                hashlist_target_limit: Some(if salted { 128 } else { 100_000 }),
                candidate_limit: if salted { Some(250_000) } else { None },
            }
        })
        .collect();
    entries.push(FormatEntry {
        name: "bcrypt",
        label: "bcrypt",
        family: "bcrypt",
        mode: "adaptive",
        digest_length: 60,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    entries.push(FormatEntry {
        name: "md5crypt",
        label: "MD5-crypt (Unix $1$)",
        family: "md5crypt",
        mode: "adaptive",
        digest_length: 22,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    entries.push(FormatEntry {
        name: "sha256crypt",
        label: "SHA-256crypt",
        family: "sha256crypt",
        mode: "adaptive",
        digest_length: 43,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    entries.push(FormatEntry {
        name: "sha512crypt",
        label: "SHA-512crypt",
        family: "sha512crypt",
        mode: "adaptive",
        digest_length: 86,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    entries.push(FormatEntry {
        name: "phpass",
        label: "PHPass portable",
        family: "phpass",
        mode: "adaptive",
        digest_length: 22,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    entries.push(FormatEntry {
        name: "lm",
        label: "LanManager (LM)",
        family: "windows",
        mode: "adaptive",
        digest_length: 32,
        supports_hashing: false,

        identifiable: false,
        candidate_search: true,
        supports_hashlist: true,
        hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
    });
    for name in hashcrypt_rs::ENCODED_FORMATS {
        entries.push(FormatEntry {
            name,
            label: format_label(name),
            family: format_family(name),
            mode: "encoded",
            digest_length: 0,
            supports_hashing: false,

            identifiable: false,
            candidate_search: true,
            supports_hashlist: true,
            hashlist_target_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
            candidate_limit: Some(hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES),
        });
    }
    Json(FormatResponse {
        api_version: API_VERSION,
        backend: "rust",
        formats: entries,
    })
}

async fn hash(
    Json(request): Json<HashRequest>,
) -> Result<Json<HashResponse>, (StatusCode, String)> {
    let algorithm = normalize_algorithm(&request.algorithm)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    let salted = algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass");
    let digest = if salted {
        let salt = request
            .salt
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "salt is required for this format".to_string(),
                )
            })?;
        hashcrypt_rs::salted_digest_hex(algorithm, &request.value, salt)
    } else {
        if request.salt.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "salt is only valid for salted formats".to_string(),
            ));
        }
        digest_hex(algorithm, request.value.as_bytes())
    }
    .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(HashResponse {
        algorithm: algorithm.to_string(),
        digest,
    }))
}

async fn salted_search(
    Json(request): Json<SaltedSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty() || request.candidates.len() > 250_000 {
        return Err((
            StatusCode::BAD_REQUEST,
            "candidates must contain between 1 and 250,000 entries".to_string(),
        ));
    }
    if request.salt.is_empty() || request.salt.len() > 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "salt must contain between 1 and 1,024 bytes".to_string(),
        ));
    }
    let result = hashcrypt_rs::search_salted_wordlist(
        &request.algorithm,
        &request.target,
        &request.salt,
        &request.candidates,
    )
    .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn bcrypt_search(
    Json(request): Json<BcryptSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty()
        || request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "candidates must contain between 1 and {} entries",
                hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            ),
        ));
    }
    let result = hashcrypt_rs::search_bcrypt_wordlist(&request.target, &request.candidates)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn md5crypt_search(
    Json(request): Json<Md5cryptSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty()
        || request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "candidates must contain between 1 and {} entries",
                hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            ),
        ));
    }
    let result = hashcrypt_rs::search_md5crypt_wordlist(&request.target, &request.candidates)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn sha512crypt_search(
    Json(request): Json<Sha512cryptSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty()
        || request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "candidates must contain between 1 and {} entries",
                hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            ),
        ));
    }
    let result = hashcrypt_rs::search_sha512crypt_wordlist(&request.target, &request.candidates)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn phpass_search(
    Json(request): Json<PhpassSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty()
        || request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "candidates must contain between 1 and {} entries",
                hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            ),
        ));
    }
    let result = hashcrypt_rs::search_phpass_wordlist(&request.target, &request.candidates)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn lm_search(
    Json(request): Json<LmSearchRequest>,
) -> Result<Json<hashcrypt_rs::SearchResult>, (StatusCode, String)> {
    if request.candidates.is_empty()
        || request.candidates.len() > hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "candidates must contain between 1 and {} entries",
                hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES
            ),
        ));
    }
    let result = hashcrypt_rs::search_lm_wordlist(&request.target, &request.candidates)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(result))
}

async fn identify(Json(request): Json<IdentifyRequest>) -> Json<hashcrypt_rs::Identification> {
    Json(identify_hash(&request.value))
}

async fn api_v1_benchmark(
    Json(request): Json<ApiV1BenchmarkRequest>,
) -> Result<Response, (StatusCode, Json<ApiV1Error>)> {
    if request.algorithms.is_empty() || request.algorithms.len() > 8 {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "select between 1 and 8 raw digest algorithms",
        ));
    }
    if !request.seconds.is_finite() || !(0.05..=2.0).contains(&request.seconds) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "benchmark duration must be between 0.05 and 2 seconds",
        ));
    }

    // The request is capped at eight algorithms above; grow only as validated entries are added.
    let mut algorithms = Vec::new();
    for name in request.algorithms {
        let algorithm = normalize_algorithm(&name).map_err(|_| {
            api_v1_error(StatusCode::BAD_REQUEST, "unsupported benchmark algorithm")
        })?;
        if !FORMATS.contains(&algorithm)
            || algorithm.ends_with("_pass_salt")
            || algorithm.ends_with("_salt_pass")
        {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                "benchmark supports raw digest algorithms only",
            ));
        }
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    if algorithms.is_empty() {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "select at least one unique raw digest algorithm",
        ));
    }

    let seconds = request.seconds;
    let results = tokio::task::spawn_blocking(move || {
        let mut results = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let started = Instant::now();
            let mut candidates = 0usize;
            while started.elapsed().as_secs_f64() < seconds {
                digest_hex(algorithm, b"HashCrypt-benchmark").map_err(|error| error.to_string())?;
                candidates = candidates.saturating_add(1);
            }
            let elapsed = started.elapsed().as_secs_f64().max(1e-12);
            results.push(ApiV1BenchmarkResult {
                algorithm: algorithm.to_string(),
                name: format_label(algorithm).to_string(),
                candidates,
                elapsed,
                rate: candidates as f64 / elapsed,
            });
        }
        Ok::<Vec<ApiV1BenchmarkResult>, String>(results)
    })
    .await
    .map_err(|_| api_v1_error(StatusCode::INTERNAL_SERVER_ERROR, "benchmark worker failed"))?
    .map_err(|_| {
        api_v1_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "benchmark execution failed",
        )
    })?;

    let count = results.len();
    let mut response = Json(ApiV1BenchmarkResponse {
        api_version: API_VERSION,
        backend: "rust",
        results,
        count,
        seconds,
        audit_saved: false,
    })
    .into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

async fn api_v1_hash(
    Json(request): Json<ApiV1HashRequest>,
) -> Result<Json<ApiV1HashResponse>, (StatusCode, Json<ApiV1Error>)> {
    if request.value.len() > 65_536 {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "value must not exceed 65,536 UTF-8 bytes",
        ));
    }
    let algorithm = normalize_algorithm(&request.algorithm)
        .map_err(|error| api_v1_error(StatusCode::BAD_REQUEST, error.to_string()))?;
    let salted = algorithm.ends_with("_pass_salt") || algorithm.ends_with("_salt_pass");
    let digest = if salted {
        let salt = request
            .salt
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                api_v1_error(
                    StatusCode::BAD_REQUEST,
                    "salt must contain between 1 and 1,024 UTF-8 bytes for this format",
                )
            })?;
        if salt.len() > 1024 {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                "salt must contain between 1 and 1,024 UTF-8 bytes for this format",
            ));
        }
        hashcrypt_rs::salted_digest_hex(algorithm, &request.value, salt)
    } else {
        if request.salt.is_some() {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                "salt is only valid for salted digest formats",
            ));
        }
        digest_hex(algorithm, request.value.as_bytes())
    }
    .map_err(|error| api_v1_error(StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(ApiV1HashResponse {
        api_version: API_VERSION,
        algorithm: algorithm.to_string(),
        digest,
    }))
}

async fn api_v1_mutate(
    Json(request): Json<ApiV1MutationRequest>,
) -> Result<Json<ApiV1MutationResponse>, (StatusCode, Json<ApiV1Error>)> {
    if request.words.is_empty() || request.words.len() > API_V1_MUTATION_MAX_WORDS {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            format!("words must contain between 1 and {API_V1_MUTATION_MAX_WORDS} entries"),
        ));
    }
    let input_bytes = request.words.iter().try_fold(0usize, |total, word| {
        if word.len() > API_V1_MUTATION_MAX_WORD_BYTES {
            return Err(api_v1_error(
                StatusCode::BAD_REQUEST,
                format!("each word must not exceed {API_V1_MUTATION_MAX_WORD_BYTES} UTF-8 bytes"),
            ));
        }
        total.checked_add(word.len()).ok_or_else(|| {
            api_v1_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "mutation input size overflow",
            )
        })
    })?;
    if input_bytes > API_V1_MUTATION_MAX_INPUT_BYTES {
        return Err(api_v1_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("total word data must not exceed {API_V1_MUTATION_MAX_INPUT_BYTES} bytes"),
        ));
    }
    let max_candidates = request
        .max_candidates
        .unwrap_or(API_V1_MUTATION_MAX_CANDIDATES);
    if !(1..=API_V1_MUTATION_MAX_CANDIDATES).contains(&max_candidates) {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            format!("max_candidates must be between 1 and {API_V1_MUTATION_MAX_CANDIDATES}"),
        ));
    }
    let candidates = hashcrypt_rs::mutations::mutate_candidates(
        request.words.iter(),
        &request.rules,
        max_candidates,
    )
    .map_err(|error| api_v1_error(StatusCode::BAD_REQUEST, error.to_string()))?;
    let output_bytes = candidates.iter().try_fold(0usize, |total, candidate| {
        total.checked_add(candidate.len()).ok_or_else(|| {
            api_v1_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "mutation output size overflow",
            )
        })
    })?;
    if output_bytes > API_V1_MUTATION_MAX_OUTPUT_BYTES {
        return Err(api_v1_error(StatusCode::PAYLOAD_TOO_LARGE,
            format!("expanded candidates exceed the {API_V1_MUTATION_MAX_OUTPUT_BYTES}-byte response limit; select fewer rules or a smaller input")));
    }
    Ok(Json(ApiV1MutationResponse {
        api_version: API_VERSION,
        rules: request.rules,
        candidate_count: candidates.len(),
        candidates,
    }))
}

async fn api_v1_identify(
    Json(request): Json<ApiV1IdentifyRequest>,
) -> Result<Json<ApiV1IdentifyResponse>, (StatusCode, Json<ApiV1Error>)> {
    let value = request.hash.trim();
    if value.is_empty()
        || value.len() > 512
        || !value.is_ascii()
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "hash must be a printable hexadecimal digest containing 1 to 512 characters",
        ));
    }
    let identified = identify_hash(value);
    Ok(Json(ApiV1IdentifyResponse {
        input: identified.input,
        ambiguous: identified.ambiguous,
        candidates: identified.candidates,
    }))
}

const WORDLIST_MAX_BYTES: usize = 10 * 1024 * 1024;
const WORDLIST_MAX_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
const WORDLIST_MAX_ENTRIES: usize = 250_000;
const WORDLIST_MAX_ENTRY_BYTES: usize = 4096;
const WORDLIST_MAX_FILES: usize = 1000;

#[derive(Debug, Deserialize)]
struct V1WordlistUpload {
    name: String,
    content: String,
}

#[derive(Debug, Serialize)]
struct V1WordlistRecord {
    api_version: u8,
    id: String,
    name: String,
    bytes: u64,
    entries: usize,
}

#[derive(Debug, Serialize)]
struct V1WordlistDetail {
    api_version: u8,
    id: String,
    name: String,
    bytes: u64,
    entries: usize,
    content: String,
}

#[derive(Debug, Serialize)]
struct V1WordlistsResponse {
    api_version: u8,
    backend: &'static str,
    wordlists: Vec<V1WordlistRecord>,
}

fn wordlist_entries(content: &str) -> Result<usize, String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if content.len() > WORDLIST_MAX_BYTES {
        return Err("wordlist exceeds the 10 MiB size limit".into());
    }
    if content.contains('\0') {
        return Err("wordlist contains binary NUL data".into());
    }
    let entries: Vec<&str> = content
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect();
    if entries.is_empty() {
        return Err("wordlist contains no usable entries".into());
    }
    if entries.len() > WORDLIST_MAX_ENTRIES {
        return Err("wordlist exceeds the 250,000-entry limit".into());
    }
    if entries
        .iter()
        .any(|entry| entry.len() > WORDLIST_MAX_ENTRY_BYTES)
    {
        return Err("each wordlist entry must be 4 KiB or smaller".into());
    }
    Ok(entries.len())
}

fn safe_wordlist_name(input: &str) -> String {
    let basename = FsPath::new(input)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let mut safe: String = basename
        .chars()
        .take(100)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    while safe.starts_with('.') {
        safe.remove(0);
    }
    while safe.ends_with('.') || safe.ends_with('-') {
        safe.pop();
    }
    if safe.is_empty() {
        "imported-wordlist.txt".to_string()
    } else {
        safe
    }
}

fn valid_wordlist_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn wordlist_root() -> Result<PathBuf, String> {
    wordlist_root_at(&crate::db::default_data_dir())
}

fn wordlist_root_at(data_dir: &FsPath) -> Result<PathBuf, String> {
    fs::create_dir_all(data_dir).map_err(|_| "wordlist storage is unavailable".to_string())?;
    let canonical_data = data_dir
        .canonicalize()
        .map_err(|_| "wordlist storage is unavailable".to_string())?;
    let root = canonical_data.join("dashboard_uploads");
    if let Ok(metadata) = fs::symlink_metadata(&root) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("wordlist storage is unavailable".into());
        }
    }
    fs::create_dir_all(&root).map_err(|_| "wordlist storage is unavailable".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|_| "wordlist storage is unavailable".to_string())?;
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|_| "wordlist storage is unavailable".to_string())?;
    if !canonical_root.starts_with(&canonical_data) {
        return Err("wordlist storage is unavailable".into());
    }
    Ok(canonical_root)
}

static WORDLIST_STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn store_wordlist(
    root: &FsPath,
    name: &str,
    content: &str,
) -> Result<V1WordlistRecord, (StatusCode, String)> {
    // Keep the quota check and file creation atomic across concurrent API requests.
    let _guard = WORDLIST_STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entries = wordlist_entries(content).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let safe_name = safe_wordlist_name(name);
    let bytes = content.len() as u64;
    let mut total = 0u64;
    let mut count = 0usize;
    let existing = fs::read_dir(root).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist storage is unavailable".into(),
        )
    })?;
    for item in existing {
        let item = item.map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist storage is unavailable".into(),
            )
        })?;
        let metadata = item.file_type().map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist storage is unavailable".into(),
            )
        })?;
        if !metadata.is_file() {
            continue;
        }
        let size = item
            .metadata()
            .map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "wordlist storage is unavailable".into(),
                )
            })?
            .len();
        total = total.saturating_add(size);
        count += 1;
    }
    if count >= WORDLIST_MAX_FILES || total.saturating_add(bytes) > WORDLIST_MAX_TOTAL_BYTES {
        return Err((
            StatusCode::INSUFFICIENT_STORAGE,
            "wordlist storage is full; remove older wordlists".into(),
        ));
    }
    let id = format!("{:032x}", rand::random::<u128>());
    let path = root.join(format!("wordlist-{id}-{safe_name}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist could not be stored".into(),
        )
    })?;
    if file.write_all(content.as_bytes()).is_err() {
        let _ = fs::remove_file(&path);
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist could not be stored".into(),
        ));
    }
    Ok(V1WordlistRecord {
        api_version: API_VERSION,
        id,
        name: safe_name,
        bytes,
        entries,
    })
}

fn python_wordlist_metadata_name(root: &FsPath, id: &str) -> Result<Option<String>, String> {
    let path = root.join(format!("wordlist-{id}.json"));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("wordlist metadata could not be read".into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 4096 {
        return Err("wordlist metadata is invalid".into());
    }
    let bytes = fs::read(&path).map_err(|_| "wordlist metadata could not be read".to_string())?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "wordlist metadata is invalid".to_string())?;
    let name = value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "wordlist metadata is invalid".to_string())?;
    Ok(Some(safe_wordlist_name(name)))
}

fn list_wordlists(root: &FsPath) -> Result<Vec<V1WordlistRecord>, String> {
    let entries = fs::read_dir(root).map_err(|_| "wordlist storage is unavailable".to_string())?;
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > WORDLIST_MAX_BYTES as u64
        {
            continue;
        }
        let filename = match entry.file_name().into_string() {
            Ok(value) => value,
            Err(_) => continue,
        };
        let rest = match filename.strip_prefix("wordlist-") {
            Some(value) => value,
            None => continue,
        };
        let (id, name) =
            if let Some(id) = rest.strip_suffix(".txt").filter(|id| valid_wordlist_id(id)) {
                let name = match python_wordlist_metadata_name(root, id) {
                    Ok(Some(value)) => value,
                    _ => continue,
                };
                (id, name)
            } else if let Some((id, legacy_name)) = rest.split_once('-') {
                if !valid_wordlist_id(id) {
                    continue;
                }
                (id, safe_wordlist_name(legacy_name))
            } else {
                continue;
            };
        let content = match fs::read_to_string(&path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let count = match wordlist_entries(&content) {
            Ok(value) => value,
            Err(_) => continue,
        };
        records.push(V1WordlistRecord {
            api_version: API_VERSION,
            id: id.to_string(),
            name,
            bytes: metadata.len(),
            entries: count,
        });
    }
    records.sort_by_key(|a| a.name.to_lowercase());
    Ok(records)
}

fn delete_wordlist(root: &FsPath, id: &str) -> Result<(), (StatusCode, String)> {
    if !valid_wordlist_id(id) {
        return Err((StatusCode::BAD_REQUEST, "invalid wordlist id".into()));
    }
    let id = id.to_ascii_lowercase();
    let current_path = root.join(format!("wordlist-{id}.txt"));
    if let Ok(metadata) = fs::symlink_metadata(&current_path) {
        if metadata.is_file() && !metadata.file_type().is_symlink() {
            let metadata_path = root.join(format!("wordlist-{id}.json"));
            let metadata_exists = match fs::symlink_metadata(&metadata_path) {
                Ok(value) if value.is_file() && !value.file_type().is_symlink() => true,
                Ok(_) => {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "wordlist metadata could not be removed".into(),
                    ))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "wordlist metadata could not be removed".into(),
                    ))
                }
            };
            fs::remove_file(&current_path).map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "wordlist could not be removed".into(),
                )
            })?;
            if metadata_exists {
                fs::remove_file(&metadata_path).map_err(|_| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "wordlist metadata could not be removed".into(),
                    )
                })?;
            }
            return Ok(());
        }
    }
    let prefix = format!("wordlist-{id}-");
    let entries = fs::read_dir(root).map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist storage is unavailable".into(),
        )
    })?;
    for entry in entries.flatten() {
        let filename = match entry.file_name().into_string() {
            Ok(value) => value,
            Err(_) => continue,
        };
        if !filename.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist could not be removed".into(),
            )
        })?;
        if metadata.is_file() && !metadata.file_type().is_symlink() {
            fs::remove_file(path).map_err(|_| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "wordlist could not be removed".into(),
                )
            })?;
            return Ok(());
        }
    }
    Err((StatusCode::NOT_FOUND, "wordlist was not found".into()))
}

async fn api_v1_list_wordlists() -> Result<Json<V1WordlistsResponse>, (StatusCode, Json<ApiV1Error>)>
{
    let root =
        wordlist_root().map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    let wordlists = list_wordlists(&root)
        .map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    Ok(Json(V1WordlistsResponse {
        api_version: API_VERSION,
        backend: "rust",
        wordlists,
    }))
}

async fn api_v1_upload_wordlist(
    Json(request): Json<V1WordlistUpload>,
) -> Result<(StatusCode, Json<V1WordlistRecord>), (StatusCode, Json<ApiV1Error>)> {
    if request.name.trim().is_empty() || request.name.len() > 512 {
        return Err(api_v1_error(
            StatusCode::BAD_REQUEST,
            "wordlist name must contain 1 to 512 bytes",
        ));
    }
    let root =
        wordlist_root().map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    let record = store_wordlist(&root, &request.name, &request.content)
        .map_err(|(status, error)| api_v1_error(status, error))?;
    Ok((StatusCode::CREATED, Json(record)))
}

async fn api_v1_get_wordlist(
    Path(id): Path<String>,
) -> Result<Json<V1WordlistDetail>, (StatusCode, Json<ApiV1Error>)> {
    if !valid_wordlist_id(&id) {
        return Err(api_v1_error(StatusCode::BAD_REQUEST, "invalid wordlist id"));
    }
    let root =
        wordlist_root().map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    let normalized_id = id.to_ascii_lowercase();
    let current_filename = format!("wordlist-{normalized_id}.txt");
    let prefix = format!("wordlist-{normalized_id}-");
    let entries = fs::read_dir(&root).map_err(|_| {
        api_v1_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "wordlist storage is unavailable",
        )
    })?;
    for entry in entries.flatten() {
        let filename = match entry.file_name().into_string() {
            Ok(value) => value,
            Err(_) => continue,
        };
        let current_format = filename == current_filename;
        if !current_format && !filename.starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|_| {
            api_v1_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist could not be read",
            )
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.len() > WORDLIST_MAX_BYTES as u64 {
            return Err(api_v1_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "wordlist exceeds the 10 MiB size limit",
            ));
        }
        let content = fs::read_to_string(&path).map_err(|_| {
            api_v1_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "wordlist could not be read",
            )
        })?;
        let count = wordlist_entries(&content)
            .map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
        let name = if current_format {
            python_wordlist_metadata_name(&root, &normalized_id)
                .map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?
                .ok_or_else(|| {
                    api_v1_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "wordlist metadata is missing",
                    )
                })?
        } else {
            safe_wordlist_name(&filename[prefix.len()..])
        };
        return Ok(Json(V1WordlistDetail {
            api_version: API_VERSION,
            id: normalized_id,
            name,
            bytes: metadata.len(),
            entries: count,
            content,
        }));
    }
    Err(api_v1_error(
        StatusCode::NOT_FOUND,
        "wordlist was not found",
    ))
}

async fn api_v1_delete_wordlist(
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ApiV1Error>)> {
    let root =
        wordlist_root().map_err(|error| api_v1_error(StatusCode::SERVICE_UNAVAILABLE, error))?;
    delete_wordlist(&root, &id).map_err(|(status, error)| api_v1_error(status, error))?;
    Ok(StatusCode::NO_CONTENT)
}

pub fn router() -> Router {
    router_with_auth(std::env::var("HASHCRYPT_API_TOKEN").ok())
}

fn router_with_auth(token: Option<String>) -> Router {
    let job_body_limit = DefaultBodyLimit::max(72 * 1024 * 1024);
    Router::new()
        .route("/healthz", get(health))
        .route("/api/formats", get(formats))
        .route("/api/v1/formats", get(formats))
        .route(
            "/api/v1/benchmark",
            post(api_v1_benchmark).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/api/v1/hash", post(api_v1_hash))
        .route(
            "/api/v1/mutate",
            post(api_v1_mutate).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/api/hash", post(hash))
        .route(
            "/api/crack/salted",
            post(salted_search).layer(job_body_limit),
        )
        .route(
            "/api/crack/bcrypt",
            post(bcrypt_search).layer(job_body_limit),
        )
        .route(
            "/api/crack/md5crypt",
            post(md5crypt_search).layer(job_body_limit),
        )
        .route(
            "/api/crack/sha512crypt",
            post(sha512crypt_search).layer(job_body_limit),
        )
        .route(
            "/api/crack/phpass",
            post(phpass_search).layer(job_body_limit),
        )
        .route("/api/crack/lm", post(lm_search).layer(job_body_limit))
        .route("/api/identify", post(identify))
        .route("/api/v1/identify", post(api_v1_identify))
        .route(
            "/api/v1/jobs",
            get(api_v1_list_jobs).post(api_v1_create_job.layer(job_body_limit)),
        )
        .route("/api/v1/jobs/hashlist", post(api_v1_create_hashlist_job))
        .route("/api/v1/jobs/{id}", get(api_v1_job_status))
        .route("/api/v1/jobs/{id}/{action}", post(api_v1_control_job))
        .route("/api/v1/jobs/{id}/checkpoint", get(api_v1_job_checkpoint))
        .route(
            "/api/v1/jobs/{id}/checkpoint/discard",
            post(api_v1_discard_job_checkpoint),
        )
        .route(
            "/api/v1/jobs/resume",
            post(api_v1_resume_job).layer(job_body_limit),
        )
        .route("/api/v1/reports", get(api_v1_reports))
        .route("/api/v1/history/clear", post(api_v1_clear_history))
        .route("/api/v1/history", get(api_v1_history))
        .route("/api/v1/history/export", get(api_v1_export_history))
        .route(
            "/api/v1/history/unlock",
            post(api_v1_history_unlock).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/api/v1/history/lock", post(api_v1_history_lock))
        .route(
            "/api/v1/wordlists",
            get(api_v1_list_wordlists)
                .post(api_v1_upload_wordlist.layer(DefaultBodyLimit::max(16 * 1024 * 1024))),
        )
        .route(
            "/api/v1/wordlists/{id}",
            get(api_v1_get_wordlist).delete(api_v1_delete_wordlist),
        )
        // Preserve the original unversioned routes for existing clients.
        .route(
            "/api/jobs",
            get(list_persisted_jobs).post(create_job.layer(job_body_limit)),
        )
        .route("/api/jobs/{id}", get(job_status))
        .route("/api/jobs/{id}/{action}", post(control_job))
        .route("/api/jobs/{id}/checkpoint", get(job_checkpoint))
        .route("/api/jobs/resume", post(resume_job).layer(job_body_limit))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .route_layer(middleware::from_fn_with_state(
            ApiAuthConfig { token },
            require_api_token,
        ))
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    struct ScopedDataDir {
        _env_guard: std::sync::MutexGuard<'static, ()>,
        _directory: tempfile::TempDir,
        previous: Option<std::ffi::OsString>,
    }

    impl ScopedDataDir {
        fn new() -> Self {
            let env_guard = lock_env();
            let directory = tempfile::tempdir().unwrap();
            let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
            std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());
            Self {
                _env_guard: env_guard,
                _directory: directory,
                previous,
            }
        }
    }

    impl Drop for ScopedDataDir {
        fn drop(&mut self) {
            if let Some(value) = self.previous.take() {
                std::env::set_var("HASHCRYPT_DATA_DIR", value);
            } else {
                std::env::remove_var("HASHCRYPT_DATA_DIR");
            }
        }
    }

    async fn lock_idle_job_lifecycle() -> tokio::sync::MutexGuard<'static, ()> {
        let guard = job_lifecycle_lock().lock().await;
        // Earlier lifecycle tests leave process-local job records behind; start
        // from an isolated idle registry while holding the lifecycle lock.
        job_store().lock().await.clear();
        guard
    }

    #[tokio::test]
    async fn delayed_job_snapshot_cannot_overwrite_newer_live_progress() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let id = format!(
            "snapshot-ordering-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let current = JobRecord {
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            salt: None,
            candidates: vec![
                "first-secret".to_string(),
                "second-secret".to_string(),
                "third-secret".to_string(),
            ],
            candidate_fingerprint: String::new(),
            next_index: 2,
            attempts: 2,
            elapsed_sec: 0.02,
            started_at: Instant::now(),
            attempts_at_start: 2,
            matched: None,
            targets: Vec::new(),
            pending_targets: Arc::new(Vec::new()),
            matches: Vec::new(),
            status: JobStatus::Paused,
            persistence_pending: false,
            in_flight: false,
            error: None,
        };
        let mut delayed = current.clone();
        delayed.next_index = 1;
        delayed.attempts = 1;
        delayed.status = JobStatus::Running;
        job_store().lock().await.insert(id.clone(), current);

        persist_job_snapshot(id.clone(), delayed).await.unwrap();
        let row = {
            let connection = crate::db::open(None).unwrap();
            crate::db::get_job_history(&connection, &id)
                .unwrap()
                .unwrap()
        };
        assert_eq!(row.status, "paused");
        assert_eq!(row.next_index, 2);
        assert_eq!(row.attempts, 2);
        assert!(!row.checkpoint_json.contains("first-secret"));
        assert!(!row.checkpoint_json.contains("second-secret"));
        assert!(!row.checkpoint_json.contains("third-secret"));

        job_store().lock().await.remove(&id);
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[test]
    fn persisted_job_status_marks_every_process_local_state_interrupted() {
        for status in ["queued", "running", "paused"] {
            assert_eq!(persisted_job_status(status), "interrupted");
        }
        for status in ["interrupted", "completed", "cancelled", "failed"] {
            assert_eq!(persisted_job_status(status), status);
        }
    }

    #[tokio::test]
    async fn api_v1_checkpoint_reports_corrupt_persisted_snapshot_as_versioned_error() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let id = "corrupt-persisted-checkpoint".to_string();
        {
            let connection = crate::db::open(None).unwrap();
            crate::db::save_job_snapshot(
                &connection,
                &id,
                "interrupted",
                "sha256",
                &"0".repeat(64),
                2,
                1,
                1,
                false,
                "{invalid checkpoint json",
                None,
            )
            .unwrap();
        }

        let response = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["api_version"], API_VERSION);
        assert!(payload["error"]
            .as_str()
            .unwrap()
            .starts_with("stored checkpoint is invalid:"));

        {
            let connection = crate::db::open(None).unwrap();
            crate::db::discard_job_checkpoint(&connection, &id).unwrap();
        }
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[test]
    fn history_clear_guard_blocks_only_active_job_states() {
        for status in [JobStatus::Queued, JobStatus::Running, JobStatus::Paused] {
            assert!(
                is_active_job_status(status),
                "{status:?} must block history clearing"
            );
        }
        for status in [
            JobStatus::Interrupted,
            JobStatus::Completed,
            JobStatus::Cancelled,
            JobStatus::Failed,
        ] {
            assert!(
                !is_active_job_status(status),
                "{status:?} must not block history clearing"
            );
        }
    }

    #[tokio::test]
    async fn history_clear_serializes_before_job_creation() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let lifecycle_guard = lock_idle_job_lifecycle().await;
        let clear_first = tokio::spawn(api_v1_clear_history());
        tokio::time::sleep(Duration::from_millis(15)).await;
        let target = hashcrypt_rs::digest_hex("sha256", b"dragon").unwrap();
        let create_after_clear = tokio::spawn(async move {
            insert_job(
                "sha256".to_string(),
                target,
                None,
                vec!["dragon".to_string()],
                0,
                0,
                None,
                Vec::new(),
                Vec::new(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(lifecycle_guard);

        let cleared = clear_first.await.unwrap();
        assert!(
            cleared.is_ok(),
            "clear-first ordering should commit successfully"
        );
        let created = create_after_clear.await.unwrap().unwrap();
        let persisted = {
            let connection = crate::db::open(None).unwrap();
            crate::db::get_job_history(&connection, &created.id).unwrap()
        };
        assert!(
            persisted.is_some(),
            "job created after clear must have a durable row"
        );

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let status = job_status(Path(created.id.clone())).await.unwrap().0.status;
            let persistence_pending = job_store()
                .lock()
                .await
                .get(&created.id)
                .is_some_and(|job| job.persistence_pending);
            if matches!(
                status,
                JobStatus::Completed | JobStatus::Failed | JobStatus::Cancelled
            ) && !persistence_pending
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "test job and its terminal audit snapshot did not finish in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let clear_after_completion = api_v1_clear_history().await;
        assert!(
            clear_after_completion.is_ok(),
            "an idle/terminal job must allow clearing"
        );
        job_store().lock().await.remove(&created.id);

        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[tokio::test]
    async fn new_job_registration_precedes_a_later_history_clear() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let lifecycle_guard = lock_idle_job_lifecycle().await;
        let target = bcrypt::hash("history-clear-race-secret", 12).unwrap();
        let create_first = tokio::spawn(async move {
            insert_job(
                "bcrypt".to_string(),
                target,
                None,
                vec![
                    "wrong-candidate-one".to_string(),
                    "wrong-candidate-two".to_string(),
                    "wrong-candidate-three".to_string(),
                ],
                0,
                0,
                None,
                Vec::new(),
                Vec::new(),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let clear_after_job = tokio::spawn(api_v1_clear_history());
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(lifecycle_guard);

        let created = create_first.await.unwrap().unwrap();
        let clear_result = clear_after_job.await.unwrap();
        match clear_result {
            Err((status, error)) => {
                assert_eq!(status, StatusCode::CONFLICT);
                assert_eq!(error.0.api_version, API_VERSION);
            }
            Ok(_) => panic!("History clear must conflict when a newly registered job is active"),
        }

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = job_status(Path(created.id.clone())).await.unwrap().0.status;
            let persistence_pending = job_store()
                .lock()
                .await
                .get(&created.id)
                .is_some_and(|job| job.persistence_pending);
            if matches!(
                status,
                JobStatus::Completed | JobStatus::Failed | JobStatus::Cancelled
            ) && !persistence_pending
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "bcrypt job and its terminal audit snapshot did not finish in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let completed_record = job_store()
            .lock()
            .await
            .get(&created.id)
            .cloned()
            .expect("completed job should remain available until its audit is committed");
        assert!(
            !completed_record.persistence_pending,
            "terminal job should release the History-clear guard after its audit commit"
        );
        let mut completed_only = HashMap::new();
        completed_only.insert(created.id.clone(), completed_record);
        assert!(
            !has_active_jobs(&completed_only),
            "a durably completed job must not block History clear"
        );
        {
            let connection = crate::db::open(None).unwrap();
            let persisted = crate::db::get_job_history(&connection, &created.id).unwrap();
            assert!(
                persisted.is_some(),
                "terminal job snapshot and audit event must be durable before clearing"
            );
            let (deleted, _) = crate::db::clear_history(&connection).unwrap();
            assert!(deleted >= 1, "the terminal audit row should be clearable");
        }
        job_store().lock().await.remove(&created.id);

        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[tokio::test]
    async fn terminal_audit_commit_remains_active_until_persisted() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let id = format!(
            "terminal-pending-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let record = JobRecord {
            algorithm: "sha256".to_string(),
            target: hashcrypt_rs::digest_hex("sha256", b"not-found").unwrap(),
            salt: None,
            candidates: vec!["different-candidate".to_string()],
            candidate_fingerprint: String::new(),
            next_index: 1,
            attempts: 1,
            elapsed_sec: 0.01,
            started_at: Instant::now(),
            attempts_at_start: 0,
            matched: None,
            targets: Vec::new(),
            pending_targets: Arc::new(Vec::new()),
            matches: Vec::new(),
            status: JobStatus::Completed,
            persistence_pending: true,
            in_flight: false,
            error: None,
        };
        job_store().lock().await.insert(id.clone(), record.clone());

        let mut pending = HashMap::new();
        pending.insert(id.clone(), record.clone());
        assert!(
            has_active_jobs(&pending),
            "terminal state with an uncommitted audit event must block History clear"
        );

        persist_job_snapshot(id.clone(), record).await.unwrap();
        let persisted_record = job_store().lock().await.get(&id).cloned().unwrap();
        assert!(
            !persisted_record.persistence_pending,
            "successful terminal snapshot transaction must release the History-clear guard"
        );
        let mut committed = HashMap::new();
        committed.insert(id.clone(), persisted_record);
        assert!(
            !has_active_jobs(&committed),
            "History clear may proceed after the terminal audit commit"
        );

        {
            let connection = crate::db::open(None).unwrap();
            let audit_rows: i64 = connection
                .query_row("SELECT COUNT(*) FROM crack_sessions", [], |row| row.get(0))
                .unwrap();
            assert_eq!(audit_rows, 1, "terminal snapshot must write its audit row");
            let (deleted, _) = crate::db::clear_history(&connection).unwrap();
            assert_eq!(deleted, 1);
            let remaining: i64 = connection
                .query_row("SELECT COUNT(*) FROM crack_sessions", [], |row| row.get(0))
                .unwrap();
            assert_eq!(
                remaining, 0,
                "clear must remove the committed terminal audit row"
            );
        }

        job_store().lock().await.remove(&id);
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[test]
    fn wordlist_library_uses_application_data_directory_not_legacy_database_parent() {
        let directory = tempfile::tempdir().unwrap();
        let root = wordlist_root_at(directory.path()).unwrap();
        let canonical_data = directory.path().canonicalize().unwrap();
        assert_eq!(
            root,
            canonical_data
                .join("dashboard_uploads")
                .canonicalize()
                .unwrap()
        );
        assert!(root.starts_with(&canonical_data));
    }

    #[test]
    fn wordlist_library_stores_lists_with_safe_names_and_deletes_by_opaque_id() {
        let directory = tempfile::tempdir().unwrap();
        let record = store_wordlist(
            directory.path(),
            "../../team list.txt",
            "# test\nalpha\nbeta\n\n",
        )
        .unwrap();
        assert_eq!(record.name, "team-list.txt");
        assert_eq!(record.entries, 2);
        let listed = list_wordlists(directory.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, record.id);
        assert_eq!(listed[0].bytes, record.bytes);
        delete_wordlist(directory.path(), &record.id).unwrap();
        assert!(list_wordlists(directory.path()).unwrap().is_empty());
    }

    #[tokio::test]
    async fn api_v1_wordlist_library_reads_and_deletes_python_dashboard_files() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let root = wordlist_root().unwrap();
        let id = "a".repeat(32);
        let content = "# shared list\nalpha\nbeta\n";
        fs::write(root.join(format!("wordlist-{id}.txt")), content).unwrap();
        fs::write(
            root.join(format!("wordlist-{id}.json")),
            r#"{"name":"Python Shared.txt"}"#,
        )
        .unwrap();

        let app = router_with_auth(None);
        let list_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/wordlists")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body = to_bytes(list_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&list_body).unwrap();
        assert_eq!(listed["wordlists"][0]["id"], id);
        assert_eq!(listed["wordlists"][0]["name"], "Python-Shared.txt");
        assert_eq!(listed["wordlists"][0]["entries"], 2);

        let detail_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/wordlists/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail_response.status(), StatusCode::OK);
        let detail_body = to_bytes(detail_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let detail: serde_json::Value = serde_json::from_slice(&detail_body).unwrap();
        assert_eq!(detail["id"], id);
        assert_eq!(detail["name"], "Python-Shared.txt");
        assert_eq!(detail["content"], content);

        let delete_response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/wordlists/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);
        assert!(!root.join(format!("wordlist-{id}.txt")).exists());
        assert!(!root.join(format!("wordlist-{id}.json")).exists());

        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[tokio::test]
    async fn api_v1_hashlist_job_searches_mixed_targets_and_persists_safe_checkpoint() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let candidates = "wrong\nalpha\nbeta\n";
        let hashlist = format!(
            "md5:{}\nsha256:{}\n",
            hashcrypt_rs::digest_hex("md5", b"alpha").unwrap(),
            hashcrypt_rs::digest_hex("sha256", b"beta").unwrap(),
        );
        let upload = |name: &str, content: &str| {
            serde_json::json!({"name": name, "content": content}).to_string()
        };
        let candidate_response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload("candidates.txt", candidates)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(candidate_response.status(), StatusCode::CREATED);
        let candidate_body = to_bytes(candidate_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let candidate_id = serde_json::from_slice::<serde_json::Value>(&candidate_body).unwrap()
            ["id"]
            .as_str()
            .unwrap()
            .to_string();

        let hashlist_response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload("targets.txt", &hashlist)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hashlist_response.status(), StatusCode::CREATED);
        let hashlist_body = to_bytes(hashlist_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let hashlist_id = serde_json::from_slice::<serde_json::Value>(&hashlist_body).unwrap()
            ["id"]
            .as_str()
            .unwrap()
            .to_string();

        let create_response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/hashlist")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "hashlist_wordlist_id": hashlist_id,
                            "wordlist_id": candidate_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_response.status(), StatusCode::OK);
        let create_body = to_bytes(create_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let created: serde_json::Value = serde_json::from_slice(&create_body).unwrap();
        assert_eq!(created["api_version"], 1);
        assert_eq!(created["backend"], "rust");
        assert_eq!(created["target_count"], 2);
        let id = created["id"].as_str().unwrap().to_string();

        let mut final_state = serde_json::Value::Null;
        for _ in 0..100 {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/jobs/{id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            final_state = serde_json::from_slice(&body).unwrap();
            if final_state["status"] == "completed" || final_state["status"] == "failed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(final_state["status"], "completed");
        assert_eq!(final_state["algorithm"], "hashlist");
        assert_eq!(final_state["target_count"], 2);
        assert_eq!(final_state["matched_count"], 2);
        assert_eq!(final_state["matched"], true);
        assert_eq!(final_state["attempts"], 3);

        let checkpoint_response = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(checkpoint_response.status(), StatusCode::OK);
        let checkpoint_body = to_bytes(checkpoint_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&checkpoint_body).unwrap();
        assert_eq!(envelope["api_version"], 1);
        assert_eq!(envelope["backend"], "rust");
        let checkpoint = &envelope["checkpoint"];
        assert_eq!(checkpoint["algorithm"], "hashlist");
        assert_eq!(checkpoint["target"], "hashlist");
        assert_eq!(checkpoint["found"], true);
        assert!(checkpoint["matched"].is_null());
        let hashlist_data = &checkpoint["hashlist"];
        assert_eq!(hashlist_data["targets"].as_array().unwrap().len(), 2);
        assert_eq!(hashlist_data["matches"].as_array().unwrap().len(), 2);
        let serialized_checkpoint = checkpoint.to_string();
        assert!(!serialized_checkpoint.contains("alpha"));
        assert!(!serialized_checkpoint.contains("beta"));

        let malformed_upload = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload(
                        "malformed-targets.txt",
                        "sha256:not-a-digest\n",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(malformed_upload.status(), StatusCode::CREATED);
        let malformed_body = to_bytes(malformed_upload.into_body(), usize::MAX)
            .await
            .unwrap();
        let malformed_id = serde_json::from_slice::<serde_json::Value>(&malformed_body).unwrap()
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
        let jobs_before_invalid = job_store().lock().await.len();
        let malformed_job = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/hashlist")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "hashlist_wordlist_id": malformed_id,
                            "wordlist_id": candidate_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(malformed_job.status(), StatusCode::BAD_REQUEST);
        assert_eq!(job_store().lock().await.len(), jobs_before_invalid);

        let salted_targets = (0..129)
            .map(|index| {
                let value = format!("candidate-{index}");
                let pepper = hex::encode(rand::random::<[u8; 32]>());
                let digest =
                    hashcrypt_rs::salted_digest_hex("sha256_pass_salt", &value, &pepper).unwrap();
                format!("sha256_pass_salt:{digest}")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let salted_upload = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload(
                        "over-limit-salted-targets.txt",
                        &salted_targets,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(salted_upload.status(), StatusCode::CREATED);
        let salted_body = to_bytes(salted_upload.into_body(), usize::MAX)
            .await
            .unwrap();
        let salted_id = serde_json::from_slice::<serde_json::Value>(&salted_body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let salted_over_limit = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/hashlist")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "hashlist_wordlist_id": salted_id,
                            "wordlist_id": candidate_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(salted_over_limit.status(), StatusCode::BAD_REQUEST);
        assert_eq!(job_store().lock().await.len(), jobs_before_invalid);

        let argon2_target = "argon2:$argon2id$v=19$m=32,t=2,p=1$aGFzaGNyeXB0LXNhbHQ$UvhyaeHg1YCkzlD3WQMbmS2owOsbG5T1QZJc4RF613E";
        let adaptive_upload = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload("adaptive-targets.txt", argon2_target)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adaptive_upload.status(), StatusCode::CREATED);
        let adaptive_body = to_bytes(adaptive_upload.into_body(), usize::MAX)
            .await
            .unwrap();
        let adaptive_id = serde_json::from_slice::<serde_json::Value>(&adaptive_body).unwrap()
            ["id"]
            .as_str()
            .unwrap()
            .to_string();
        let adaptive_candidates = (0..129)
            .map(|index| format!("candidate-{index}"))
            .collect::<Vec<_>>()
            .join("\n");
        let adaptive_candidates_upload = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wordlists")
                    .header("content-type", "application/json")
                    .body(Body::from(upload(
                        "adaptive-candidates.txt",
                        &adaptive_candidates,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adaptive_candidates_upload.status(), StatusCode::CREATED);
        let adaptive_candidates_body = to_bytes(adaptive_candidates_upload.into_body(), usize::MAX)
            .await
            .unwrap();
        let adaptive_candidates_id =
            serde_json::from_slice::<serde_json::Value>(&adaptive_candidates_body).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();
        let adaptive_over_limit = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/hashlist")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "hashlist_wordlist_id": adaptive_id,
                            "wordlist_id": adaptive_candidates_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adaptive_over_limit.status(), StatusCode::BAD_REQUEST);
        assert_eq!(job_store().lock().await.len(), jobs_before_invalid);

        job_store().lock().await.remove(&id);
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[tokio::test]
    async fn api_v1_hashlist_checkpoint_resumes_with_verified_partial_matches() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let candidates = vec!["alpha".to_string(), "beta".to_string(), "wrong".to_string()];
        let md5_target = hashcrypt_rs::digest_hex("md5", b"alpha").unwrap();
        let sha_target = hashcrypt_rs::digest_hex("sha256", b"beta").unwrap();
        let targets = vec![
            hashcrypt_rs::HashTarget {
                algorithm: "md5".to_string(),
                target: md5_target.clone(),
            },
            hashcrypt_rs::HashTarget {
                algorithm: "sha256".to_string(),
                target: sha_target,
            },
        ];
        let checkpoint_data = HashlistCheckpointData {
            targets: targets.clone(),
            matches: vec![HashlistCheckpointMatch {
                algorithm: "md5".to_string(),
                target: md5_target,
                candidate_index: 0,
            }],
        };
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "hashlist".to_string(),
            target: String::new(),
            hashlist: Some(checkpoint_data),
            salt: None,
            next_index: 1,
            total_candidates: candidates.len(),
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: None,
        };
        assert!(validate_checkpoint(&checkpoint, &candidates).is_ok());

        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/resume")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "checkpoint": checkpoint,
                            "candidates": candidates,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(created["api_version"], 1);
        assert_eq!(created["backend"], "rust");
        let id = created["id"].as_str().unwrap().to_string();

        let mut final_state = serde_json::Value::Null;
        for _ in 0..100 {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/jobs/{id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            final_state = serde_json::from_slice(&body).unwrap();
            if final_state["status"] == "completed" || final_state["status"] == "failed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(final_state["status"], "completed");
        assert_eq!(final_state["target_count"], 2);
        assert_eq!(final_state["matched_count"], 2);
        assert_eq!(final_state["attempts"], 2);

        job_store().lock().await.remove(&id);
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }

    #[test]
    fn concurrent_wordlist_uploads_cannot_exceed_file_quota() {
        use std::sync::{Arc, Barrier};

        let directory = tempfile::tempdir().unwrap();
        for index in 0..(WORDLIST_MAX_FILES - 1) {
            fs::write(directory.path().join(format!("existing-{index}.txt")), b"x").unwrap();
        }

        let barrier = Arc::new(Barrier::new(8));
        let root = Arc::new(directory.path().to_path_buf());
        let workers: Vec<_> = (0..8)
            .map(|index| {
                let barrier = Arc::clone(&barrier);
                let root = Arc::clone(&root);
                std::thread::spawn(move || {
                    barrier.wait();
                    store_wordlist(&root, &format!("concurrent-{index}.txt"), "candidate").is_ok()
                })
            })
            .collect();

        let successful = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(|succeeded| *succeeded)
            .count();
        assert_eq!(successful, 1);
        assert_eq!(
            fs::read_dir(directory.path()).unwrap().count(),
            WORDLIST_MAX_FILES
        );
    }

    #[test]
    fn async_hashlist_limits_enforce_salted_adaptive_and_encoded_caps() {
        let salted = vec![
            hashcrypt_rs::HashTarget {
                algorithm: "md5_pass_salt".to_string(),
                target: format!("salt:{}", "0".repeat(32)),
            };
            129
        ];
        assert_eq!(
            verify_hashlist_targets(&salted, 250_000).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );

        let adaptive = vec![hashcrypt_rs::HashTarget {
            algorithm: "bcrypt".to_string(),
            target: "$2b$12$invalid-placeholder-target".to_string(),
        }];
        assert!(verify_hashlist_targets(&adaptive, 128).is_ok());
        assert_eq!(
            verify_hashlist_targets(&adaptive, 129).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );

        let encoded = vec![hashcrypt_rs::HashTarget {
            algorithm: "argon2".to_string(),
            target: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$ZGF0YQ".to_string(),
        }];
        assert!(verify_hashlist_targets(&encoded, 128).is_ok());
        assert_eq!(
            verify_hashlist_targets(&encoded, 129).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn wordlist_library_rejects_invalid_or_oversized_content() {
        let directory = tempfile::tempdir().unwrap();
        assert!(store_wordlist(directory.path(), "empty.txt", "  \n# comment\n").is_err());
        assert!(store_wordlist(directory.path(), "binary.txt", "alpha\0beta").is_err());
        assert!(store_wordlist(
            directory.path(),
            "long.txt",
            &format!("{}\n", "x".repeat(4097))
        )
        .is_err());
        assert!(delete_wordlist(directory.path(), "../escape").is_err());
        assert!(list_wordlists(directory.path()).unwrap().is_empty());
    }

    #[test]
    fn wordlist_library_does_not_follow_symlink_entries() {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let outside = tempfile::NamedTempFile::new().unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.path(),
            directory
                .path()
                .join("wordlist-0123456789abcdef0123456789abcdef-link.txt"),
        )
        .unwrap();
        assert!(list_wordlists(directory.path()).unwrap().is_empty());
    }

    #[tokio::test]
    async fn v1_benchmark_runs_only_bounded_raw_digests_without_audit_writes() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/benchmark")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithms": ["sha256", "md5"],
                            "seconds": 0.05
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["backend"], "rust");
        assert_eq!(value["count"], 2);
        assert_eq!(value["seconds"], 0.05);
        assert_eq!(value["audit_saved"], false);
        assert_eq!(value["results"][0]["algorithm"], "sha256");
        assert_eq!(value["results"][1]["algorithm"], "md5");
        for result in value["results"].as_array().unwrap() {
            assert!(result["candidates"].as_u64().unwrap() > 0);
            assert!(result["elapsed"].as_f64().unwrap() >= 0.05);
            assert!(result["rate"].as_f64().unwrap() > 0.0);
        }

        let unsupported = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/benchmark")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithms": ["bcrypt"], "seconds": 0.05
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unsupported.status(), StatusCode::BAD_REQUEST);

        let unbounded = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/benchmark")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithms": ["sha256"], "seconds": 2.01
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unbounded.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn v1_reports_rejects_unsupported_periods_and_returns_shared_envelope() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let invalid = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/reports?days=14")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(invalid.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"]
            .as_str()
            .unwrap_or_default()
            .contains("7, 30, or 90"));

        let valid = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/reports?days=7")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(valid.status(), StatusCode::OK);
        assert_eq!(valid.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = to_bytes(valid.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["backend"], "rust");
        assert_eq!(value["report"]["days"], 7);
        assert_eq!(value["report"]["daily"].as_array().unwrap().len(), 7);

        if let Some(value) = previous {
            std::env::set_var("HASHCRYPT_DATA_DIR", value);
        } else {
            std::env::remove_var("HASHCRYPT_DATA_DIR");
        }
    }

    #[tokio::test]
    async fn v1_history_rejects_invalid_filters_with_versioned_errors() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?status=unknown")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"]
            .as_str()
            .unwrap_or_default()
            .contains("status"));

        let invalid_algorithm = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?algo=not-a-supported-algorithm")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_algorithm.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(invalid_algorithm.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"]
            .as_str()
            .unwrap_or_default()
            .contains("algorithm"));

        let invalid_export_algorithm = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history/export?algo=not-a-supported-algorithm")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_export_algorithm.status(), StatusCode::BAD_REQUEST);

        let invalid_plaintext = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?include_plaintext=maybe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_plaintext.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(invalid_plaintext.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"]
            .as_str()
            .unwrap_or_default()
            .contains("include_plaintext"));
    }

    #[test]
    fn history_filter_normalization_matches_python_semantics() {
        let query = V1HistoryQuery {
            algo: Some(" SHA-256 ".into()),
            status: Some(" RECOVERED ".into()),
            q: Some("  abc123  ".into()),
            from: Some(" 2026-12-07 ".into()),
            to: Some(" 2026-12-08 ".into()),
            limit: Some(25),
            offset: None,
            include_plaintext: None,
        };
        let filters = normalize_v1_history_filters(&query).unwrap();
        assert_eq!(filters.algorithm, Some("sha256"));
        assert_eq!(filters.status, Some("recovered"));
        assert_eq!(filters.query.as_deref(), Some("abc123"));
        assert_eq!(filters.from.as_deref(), Some("2026-12-07"));
        assert_eq!(filters.to.as_deref(), Some("2026-12-08"));

        let invalid = V1HistoryQuery {
            algo: Some("not-a-supported-algorithm".into()),
            status: None,
            q: None,
            from: None,
            to: None,
            limit: None,
            offset: None,
            include_plaintext: None,
        };
        assert!(normalize_v1_history_filters(&invalid).is_err());
    }

    #[tokio::test]
    async fn v1_history_export_rejects_unbounded_limits_with_versioned_errors() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history/export?limit=1001")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"].as_str().unwrap_or_default().contains("1000"));
    }

    #[tokio::test]
    async fn v1_history_export_and_clear_sanitize_storage_failures() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let blocked_data_dir = directory.path().join("not-a-directory");
        fs::write(&blocked_data_dir, b"this path is a file, not a directory").unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", &blocked_data_dir);

        let cases = [
            (
                Method::GET,
                "/api/v1/history",
                "audit history is temporarily unavailable",
            ),
            (
                Method::GET,
                "/api/v1/history/export",
                "audit history export is temporarily unavailable",
            ),
            (
                Method::POST,
                "/api/v1/history/clear",
                "audit history could not be cleared",
            ),
        ];
        // Earlier lifecycle tests intentionally leave process-local job
        // records behind. This regression targets storage error sanitization,
        // so start with an isolated idle registry before exercising the route.
        job_store().lock().await.clear();
        for (method, uri, expected_error) in cases {
            let response = router()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["api_version"], API_VERSION);
            assert_eq!(value["error"], expected_error);
            assert!(
                !value
                    .to_string()
                    .contains(&blocked_data_dir.to_string_lossy().to_string()),
                "{uri} must not disclose the private data path"
            );
        }

        if let Some(value) = previous {
            std::env::set_var("HASHCRYPT_DATA_DIR", value);
        } else {
            std::env::remove_var("HASHCRYPT_DATA_DIR");
        }
    }

    #[tokio::test]
    async fn v1_history_read_paths_sanitize_query_failures_after_database_opens() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        // Keep SQLite valid and openable, but omit the method column selected
        // by both History read paths. This forces a query error, not an open error.
        {
            let connection =
                rusqlite::Connection::open(directory.path().join("audit_log.db")).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE crack_sessions (
                        id INTEGER PRIMARY KEY,
                        ts_utc TEXT NOT NULL,
                        hash_algo TEXT NOT NULL,
                        target_hash TEXT NOT NULL,
                        found INTEGER NOT NULL
                    );",
                )
                .unwrap();
        }

        for (uri, expected_error) in [
            (
                "/api/v1/history",
                "audit history is temporarily unavailable",
            ),
            (
                "/api/v1/history/export",
                "audit history export is temporarily unavailable",
            ),
        ] {
            let response = router()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");

            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body_text = String::from_utf8(body.to_vec()).unwrap();
            let value: serde_json::Value = serde_json::from_str(&body_text).unwrap();
            assert_eq!(value["api_version"], API_VERSION, "{uri}");
            assert_eq!(value["error"], expected_error, "{uri}");
            assert!(!body_text.contains(directory.path().to_str().unwrap()));
            assert!(!body_text.contains("no such column"));
        }

        if let Some(value) = previous {
            std::env::set_var("HASHCRYPT_DATA_DIR", value);
        } else {
            std::env::remove_var("HASHCRYPT_DATA_DIR");
        }
    }

    #[tokio::test]
    async fn v1_history_unlock_session_decrypts_only_explicitly_requested_rows() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let passphrase = "hashcrypt-api-unlock-pass";
        let target = "0cc175b9c0f1b6a831c399e269772661";
        {
            let connection = crate::db::open(None).unwrap();
            crate::db::log_audit(
                &connection,
                "md5",
                target,
                "dictionary",
                true,
                1,
                1,
                0.01,
                100.0,
                Some("fixture.txt"),
                Some("secret-recovered-value"),
                Some(passphrase),
                None,
            )
            .unwrap();
        }

        let locked = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked.status(), StatusCode::OK);
        assert_eq!(locked.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = to_bytes(locked.into_body(), usize::MAX).await.unwrap();
        let locked_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let locked_row = &locked_json["history"][0];
        assert_eq!(locked_row["plaintext_encrypted"], true);
        assert!(locked_row.get("plaintext").is_none());
        let stats = &locked_json["stats"];
        assert_eq!(stats["sessions"], 1);
        assert_eq!(stats["recovered"], 1);
        assert_eq!(stats["attempts"], 1);
        assert!((stats["average_elapsed"].as_f64().unwrap() - 0.01).abs() < 0.001);
        assert_eq!(stats["best_rate"], 100.0);
        assert_eq!(stats["wordlists_tracked"], 0);

        let safe_export = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(safe_export.status(), StatusCode::OK);
        assert_eq!(
            safe_export.headers().get(CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = to_bytes(safe_export.into_body(), usize::MAX).await.unwrap();
        let safe_export_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(safe_export_json["api_version"], 1);
        assert_eq!(safe_export_json["backend"], "rust");
        assert_eq!(safe_export_json["count"], 1);
        assert!(safe_export_json["exported_at"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(safe_export_json["filters"]["status"], "all");
        assert_eq!(safe_export_json["history"].as_array().unwrap().len(), 1);
        let safe_export_row = &safe_export_json["history"][0];
        assert_eq!(safe_export_row["plaintext_encrypted"], true);
        assert!(safe_export_row.get("plaintext").is_none());
        assert!(safe_export_row.get("wordlist").is_none());
        assert!(safe_export_row.get("salt_used").is_none());
        assert!(safe_export_row.get("user_note").is_none());

        let no_session = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?include_plaintext=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_session.status(), StatusCode::UNAUTHORIZED);

        let bad_unlock = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/history/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"passphrase":"incorrect-passphrase"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_unlock.status(), StatusCode::UNAUTHORIZED);

        let unlocked = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/history/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"passphrase":passphrase}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlocked.status(), StatusCode::OK);
        assert_eq!(unlocked.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            unlocked.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let body = to_bytes(unlocked.into_body(), usize::MAX).await.unwrap();
        let unlocked_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(unlocked_json["unlocked"], true);
        let token = unlocked_json["session_token"].as_str().unwrap();

        let history = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?include_plaintext=true")
                    .header("x-hashcrypt-unlock-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(history.status(), StatusCode::OK);
        assert_eq!(history.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            history.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let body = to_bytes(history.into_body(), usize::MAX).await.unwrap();
        let history_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            history_json["history"][0]["plaintext"],
            "secret-recovered-value"
        );

        let exported = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history/export?include_plaintext=true")
                    .header("x-hashcrypt-unlock-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exported.status(), StatusCode::OK);
        assert_eq!(exported.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            exported.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let body = to_bytes(exported.into_body(), usize::MAX).await.unwrap();
        let export_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(export_json["api_version"], 1);
        assert_eq!(export_json["backend"], "rust");
        assert_eq!(export_json["count"], 1);
        assert_eq!(export_json["filters"]["status"], "all");
        assert!(export_json["exported_at"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(
            export_json["history"][0]["plaintext"],
            "secret-recovered-value"
        );

        let locked_again = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/history/lock")
                    .header("x-hashcrypt-unlock-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_again.status(), StatusCode::OK);
        assert_eq!(
            locked_again.headers().get(CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            locked_again
                .headers()
                .get("x-content-type-options")
                .unwrap(),
            "nosniff"
        );
        let after_lock = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?include_plaintext=true")
                    .header("x-hashcrypt-unlock-token", token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_lock.status(), StatusCode::UNAUTHORIZED);

        let re_unlocked = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/history/unlock")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"passphrase":passphrase}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(re_unlocked.status(), StatusCode::OK);
        let body = to_bytes(re_unlocked.into_body(), usize::MAX).await.unwrap();
        let re_unlocked_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let expiring_token = re_unlocked_json["session_token"]
            .as_str()
            .unwrap()
            .to_string();
        {
            let mut sessions = history_unlock_sessions().lock().await;
            let session = sessions
                .get_mut(&expiring_token)
                .expect("new unlock session is registered");
            session.expires_at = Instant::now() - Duration::from_secs(1);
        }
        let expired = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history?include_plaintext=true")
                    .header("x-hashcrypt-unlock-token", &expiring_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
        let expired_export = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/history/export?include_plaintext=true")
                    .header("x-hashcrypt-unlock-token", &expiring_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired_export.status(), StatusCode::UNAUTHORIZED);

        if let Some(value) = previous {
            std::env::set_var("HASHCRYPT_DATA_DIR", value);
        } else {
            std::env::remove_var("HASHCRYPT_DATA_DIR");
        }
    }

    #[tokio::test]
    async fn v1_async_jobs_expand_mutations_before_checkpointing() {
        let _data_dir = ScopedDataDir::new();
        let target = hashcrypt_rs::digest_hex("sha256", b"never-match").unwrap();
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithm": "sha256",
                            "target": target,
                            "candidates": ["hash"],
                            "rules": ["capitalize"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(created["api_version"], 1);
        assert_eq!(created["backend"], "rust");
        assert_eq!(created["total_candidates"], 2);
        let id = created["id"].as_str().unwrap();

        let checkpoint = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(checkpoint.status(), StatusCode::OK);
        let body = to_bytes(checkpoint.into_body(), usize::MAX).await.unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["api_version"], 1);
        assert_eq!(envelope["backend"], "rust");
        let checkpoint = &envelope["checkpoint"];
        let expanded = vec!["hash".to_string(), "Hash".to_string()];
        assert_eq!(checkpoint["total_candidates"], 2);
        assert_eq!(
            checkpoint["candidate_fingerprint"],
            candidate_fingerprint(&expanded).unwrap(),
        );
    }

    #[tokio::test]
    async fn v1_async_job_mutation_rejects_unknown_rules_and_budget_overruns() {
        for payload in [
            serde_json::json!({
                "algorithm": "sha256",
                "target": "00".repeat(32),
                "candidates": ["hash"],
                "rules": ["not-a-rule"]
            }),
            serde_json::json!({
                "algorithm": "sha256",
                "target": "00".repeat(32),
                "candidates": ["hash"],
                "rules": ["capitalize"],
                "max_candidates": 1
            }),
            serde_json::json!({
                "algorithm": "sha256",
                "target": "00".repeat(32),
                "candidates": ["hash"],
                "max_candidates": 10
            }),
        ] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/jobs")
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["api_version"], 1);
            assert!(!value["error"].as_str().unwrap_or_default().is_empty());
        }
    }

    #[tokio::test]
    async fn v1_job_validation_errors_use_the_versioned_json_envelope() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithm": "not-supported",
                            "target": "00",
                            "candidates": ["candidate"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(!value["error"].as_str().unwrap_or_default().is_empty());
    }

    #[test]
    fn v1_job_capabilities_serialize_every_lifecycle_flag_explicitly() {
        let response = V1JobsResponse {
            api_version: API_VERSION,
            backend: "rust",
            capabilities: V1JobCapabilities {
                read: true,
                read_detail: true,
                create: true,
                pause: true,
                resume: true,
                cancel: true,
                checkpoint: true,
                discard_checkpoint: true,
            },
            jobs: Vec::new(),
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["capabilities"]["read"], true);
        assert_eq!(value["capabilities"]["read_detail"], true);
        assert_eq!(value["capabilities"]["create"], true);
        assert_eq!(value["capabilities"]["pause"], true);
        assert_eq!(value["capabilities"]["resume"], true);
        assert_eq!(value["capabilities"]["cancel"], true);
        assert_eq!(value["capabilities"]["checkpoint"], true);
        assert_eq!(value["capabilities"]["discard_checkpoint"], true);
        assert_eq!(value["jobs"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn local_api_rejects_untrusted_hosts_and_cross_origin_mutations() {
        assert!(local_host_is_allowed("127.0.0.1:5001"));
        assert!(local_host_is_allowed("localhost:5001"));
        assert!(local_host_is_allowed("[::1]:5001"));
        assert!(!local_host_is_allowed("hashcrypt.example:5001"));
        assert!(!local_host_is_allowed("[::1]evil.example"));
        assert!(!local_host_is_allowed("localhost:5001@evil.example"));
        assert!(!local_host_is_allowed("[localhost]:5001"));
        assert!(request_origin_is_local_and_same_origin(
            &Method::POST,
            Some("127.0.0.1:5001"),
            Some("http://127.0.0.1:5001")
        ));
        assert!(!request_origin_is_local_and_same_origin(
            &Method::POST,
            Some("127.0.0.1:5001"),
            Some("http://attacker.example")
        ));
        assert!(!request_origin_is_local_and_same_origin(
            &Method::POST,
            None,
            Some("http://attacker.example")
        ));
        assert!(!request_origin_is_local_and_same_origin(
            &Method::GET,
            Some("attacker.example"),
            None
        ));
        assert!(request_origin_is_local_and_same_origin(
            &Method::POST,
            Some("127.0.0.1:5001"),
            None
        ));
    }

    #[test]
    fn formats_catalog_has_no_unknown_labels_or_other_families() {
        for name in FORMATS {
            assert_ne!(
                format_label(name),
                "Unknown",
                "format {name} is missing a friendly label"
            );
            assert_ne!(
                format_family(name),
                "other",
                "format {name} is missing a family classification"
            );
        }
        assert!(expected_hex_len("krb5tgs").is_err());
        assert!(expected_hex_len("krb5asrep").is_err());
        let bom_parsed =
            hashcrypt_rs::parse_hashlist("\u{feff}md5:5f4dcc3b5aa765d61d8327deb882cf99\n", None)
                .unwrap();
        assert_eq!(bom_parsed.len(), 1);
        assert_eq!(bom_parsed[0].algorithm, "md5");
    }

    #[test]
    fn load_saved_wordlist_content_reads_python_layout_and_strips_bom() {
        let dir = tempfile::tempdir().unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        fs::write(
            dir.path().join(format!("wordlist-{id}.txt")),
            "\u{feff}alpha\nbeta\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(format!("wordlist-{id}.json")),
            r#"{"name":"shared.txt"}"#,
        )
        .unwrap();
        let content = load_saved_wordlist_content(dir.path(), &id.to_uppercase()).unwrap();
        assert_eq!(content, "alpha\nbeta\n");
    }

    #[test]
    fn bearer_token_comparison_rejects_empty_and_mismatched_values() {
        assert!(constant_time_token_eq(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef"
        ));
        assert!(!constant_time_token_eq(
            "",
            "0123456789abcdef0123456789abcdef"
        ));
        assert!(!constant_time_token_eq(
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef"
        ));
        assert!(!constant_time_token_eq(
            "short",
            "0123456789abcdef0123456789abcdef"
        ));
    }

    #[tokio::test]
    async fn configured_api_token_is_required_for_all_routes() {
        let protected = router_with_auth(Some("0123456789abcdef0123456789abcdef".to_string()));
        let missing = protected
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/formats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let invalid = protected
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/formats")
                    .header(AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);

        let valid = protected
            .oneshot(
                Request::builder()
                    .uri("/api/formats")
                    .header(AUTHORIZATION, "Bearer 0123456789abcdef0123456789abcdef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(valid.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_and_catalog_endpoints_are_available() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["backend"], "rust");
        assert_eq!(value["status"], "ok");

        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/api/formats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["backend"], "rust");
        let formats = value["formats"].as_array().unwrap();
        let md5 = formats.iter().find(|item| item["name"] == "md5").unwrap();
        assert_eq!(md5["label"], "MD5");
        assert_eq!(md5["family"], "md");
        assert_eq!(md5["digest_length"], 32);
        assert_eq!(md5["supports_hashing"], true);
        assert_eq!(md5["identifiable"], true);
        assert_eq!(md5["candidate_search"], true);
        assert_eq!(md5["supports_hashlist"], true);
        assert_eq!(md5["hashlist_target_limit"], 100_000);
        let sha512_224 = formats
            .iter()
            .find(|item| item["name"] == "sha512_224")
            .unwrap();
        assert_eq!(sha512_224["label"], "SHA-512/224");
        assert_eq!(sha512_224["digest_length"], 56);
        let salted = formats
            .iter()
            .find(|item| item["name"] == "sha256_pass_salt")
            .unwrap();
        assert_eq!(salted["mode"], "salted");
        assert_eq!(salted["identifiable"], false);
        assert_eq!(salted["candidate_search"], true);
        assert_eq!(salted["supports_hashlist"], true);
        assert_eq!(salted["hashlist_target_limit"], 128);
        assert_eq!(salted["candidate_limit"], 250_000);
        let bcrypt = formats
            .iter()
            .find(|item| item["name"] == "bcrypt")
            .unwrap();
        assert_eq!(bcrypt["mode"], "adaptive");
        assert_eq!(bcrypt["digest_length"], 60);
        assert_eq!(bcrypt["supports_hashing"], false);
        assert_eq!(bcrypt["identifiable"], false);
        assert_eq!(bcrypt["candidate_search"], true);
        assert_eq!(bcrypt["supports_hashlist"], true);
        assert_eq!(bcrypt["hashlist_target_limit"], 128);
        assert_eq!(bcrypt["candidate_limit"], 128);
        let md5crypt = formats
            .iter()
            .find(|item| item["name"] == "md5crypt")
            .unwrap();
        assert_eq!(md5crypt["mode"], "adaptive");
        assert_eq!(md5crypt["digest_length"], 22);
        assert_eq!(md5crypt["supports_hashing"], false);
        assert_eq!(md5crypt["candidate_search"], true);
        assert_eq!(md5crypt["supports_hashlist"], true);
        assert_eq!(md5crypt["hashlist_target_limit"], 128);
        assert_eq!(md5crypt["candidate_limit"], 128);
        let sha256crypt = formats
            .iter()
            .find(|item| item["name"] == "sha256crypt")
            .unwrap();
        assert_eq!(sha256crypt["mode"], "adaptive");
        assert_eq!(sha256crypt["digest_length"], 43);
        assert_eq!(sha256crypt["supports_hashing"], false);
        assert_eq!(sha256crypt["candidate_search"], true);
        assert_eq!(sha256crypt["supports_hashlist"], true);
        assert_eq!(sha256crypt["hashlist_target_limit"], 128);
        assert_eq!(sha256crypt["candidate_limit"], 128);
        let sha512crypt = formats
            .iter()
            .find(|item| item["name"] == "sha512crypt")
            .unwrap();
        assert_eq!(sha512crypt["mode"], "adaptive");
        assert_eq!(sha512crypt["digest_length"], 86);
        assert_eq!(sha512crypt["supports_hashing"], false);
        assert_eq!(sha512crypt["candidate_search"], true);
        assert_eq!(sha512crypt["supports_hashlist"], true);
        assert_eq!(sha512crypt["hashlist_target_limit"], 128);
        assert_eq!(sha512crypt["candidate_limit"], 128);
        let phpass = formats
            .iter()
            .find(|item| item["name"] == "phpass")
            .unwrap();
        assert_eq!(phpass["mode"], "adaptive");
        assert_eq!(phpass["digest_length"], 22);
        assert_eq!(phpass["supports_hashing"], false);
        assert_eq!(phpass["candidate_search"], true);
        assert_eq!(phpass["supports_hashlist"], true);
        assert_eq!(phpass["hashlist_target_limit"], 128);
        assert_eq!(phpass["candidate_limit"], 128);
        let lm = formats.iter().find(|item| item["name"] == "lm").unwrap();
        assert_eq!(lm["mode"], "adaptive");
        assert_eq!(lm["digest_length"], 32);
        assert_eq!(lm["supports_hashing"], false);
        assert_eq!(lm["candidate_search"], true);
        assert_eq!(lm["supports_hashlist"], true);
        assert_eq!(lm["hashlist_target_limit"], 128);
        assert_eq!(lm["candidate_limit"], 128);
        let encoded = formats
            .iter()
            .find(|item| item["name"] == "joomla_md5")
            .unwrap();
        assert_eq!(encoded["mode"], "encoded");
        assert_eq!(encoded["digest_length"], 0);
        assert_eq!(encoded["supports_hashing"], false);
        assert_eq!(encoded["identifiable"], false);
        assert_eq!(encoded["candidate_search"], true);
        assert_eq!(encoded["supports_hashlist"], true);
        assert_eq!(encoded["candidate_limit"], 128);
        let wpa = formats
            .iter()
            .find(|item| item["name"] == "wpa_pmkid")
            .unwrap();
        assert_eq!(wpa["label"], "WPA/WPA2 PMKID (22000)");
        let scrypt = formats
            .iter()
            .find(|item| item["name"] == "scrypt")
            .unwrap();
        assert_eq!(scrypt["label"], "scrypt (PHC)");
        assert_eq!(scrypt["mode"], "encoded");
        assert_eq!(scrypt["supports_hashing"], false);
        assert_eq!(scrypt["candidate_search"], true);
        assert_eq!(scrypt["supports_hashlist"], true);
        assert_eq!(scrypt["hashlist_target_limit"], 128);
        assert_eq!(scrypt["candidate_limit"], 128);
        let wpa_eapol = formats
            .iter()
            .find(|item| item["name"] == "wpa_eapol")
            .unwrap();
        assert_eq!(wpa_eapol["label"], "WPA EAPOL handshake (22000)");
        assert_eq!(wpa_eapol["family"], "wpa");
        assert_eq!(wpa_eapol["mode"], "encoded");
        assert_eq!(wpa_eapol["supports_hashing"], false);
        assert_eq!(wpa_eapol["candidate_search"], true);
        assert_eq!(wpa_eapol["supports_hashlist"], true);
        assert_eq!(wpa_eapol["hashlist_target_limit"], 128);
        assert_eq!(wpa_eapol["candidate_limit"], 128);
        for (name, label) in [
            ("krb5tgs", "Kerberos 5 TGS-REP (etype 23)"),
            ("krb5asrep", "Kerberos 5 AS-REP (etype 23)"),
        ] {
            let kerberos = formats.iter().find(|item| item["name"] == name).unwrap();
            assert_eq!(kerberos["label"], label);
            assert_eq!(kerberos["family"], "kerberos");
            assert_eq!(kerberos["mode"], "encoded");
            assert_eq!(kerberos["supports_hashing"], false);
            assert_eq!(kerberos["candidate_search"], true);
            assert_eq!(kerberos["supports_hashlist"], true);
            assert_eq!(kerberos["hashlist_target_limit"], 128);
            assert_eq!(kerberos["candidate_limit"], 128);
        }
        let argon2 = formats
            .iter()
            .find(|item| item["name"] == "argon2")
            .unwrap();
        assert_eq!(argon2["label"], "Argon2 (id/i/d)");
        assert_eq!(argon2["mode"], "encoded");
        assert_eq!(argon2["supports_hashing"], false);
        assert_eq!(argon2["candidate_search"], true);
        assert_eq!(argon2["supports_hashlist"], true);
        assert_eq!(argon2["hashlist_target_limit"], 128);
        assert_eq!(argon2["candidate_limit"], 128);
    }

    #[tokio::test]
    async fn api_v1_mutation_endpoint_returns_bounded_deduplicated_candidates() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mutate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"words":["hash","hash"],"rules":["capitalize","leetspeak"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["candidate_count"], 3);
        assert_eq!(value["candidates"][0], "hash");
        assert_eq!(value["candidates"][1], "Hash");
        assert_eq!(value["candidates"][2], "h45h");

        let unknown_rule = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mutate")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"words":["hash"],"rules":["not-a-rule"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_rule.status(), StatusCode::BAD_REQUEST);

        let over_limit = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mutate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"words":["hash"],"rules":["append-digits"],"max_candidates":10}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_limit.status(), StatusCode::BAD_REQUEST);

        let oversized_word = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mutate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "words": ["x".repeat(API_V1_MUTATION_MAX_WORD_BYTES + 1)],
                            "rules": []
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized_word.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn hash_endpoint_returns_canonical_algorithm_names() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"algorithm":"SHA-512/224","value":"abc"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["algorithm"], "sha512_224");
        assert_eq!(
            value["digest"],
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
        );
    }

    #[tokio::test]
    async fn salted_hash_requires_salt_and_respects_concatenation_order() {
        let missing_salt = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"algorithm":"md5_pass_salt","value":"hashcrypt"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_salt.status(), StatusCode::BAD_REQUEST);

        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"algorithm":"md5_pass_salt","value":"hashcrypt","salt":"pepper"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["algorithm"], "md5_pass_salt");
        assert_eq!(
            value["digest"],
            hashcrypt_rs::digest_hex("md5", b"hashcryptpepper").unwrap()
        );
    }

    #[tokio::test]
    async fn salted_search_endpoint_enforces_bounds_and_returns_match() {
        #[derive(serde::Deserialize)]
        struct V {
            pass: String,
            salt: String,
            candidates: Vec<String>,
        }
        let vectors: V =
            serde_json::from_str(include_str!("../tests/fixtures/salted-vectors.json"))
                .expect("salted API test vectors must be valid JSON");
        let target =
            hashcrypt_rs::salted_digest_hex("md5_pass_salt", &vectors.pass, &vectors.salt).unwrap();
        let payload = serde_json::json!({
            "algorithm": "md5_pass_salt",
            "target": target,
            "salt": vectors.salt,
            "candidates": vectors.candidates,
        });
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/salted")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "hashcrypt");
    }

    #[tokio::test]
    async fn salted_search_endpoint_rejects_oversized_candidate_lists() {
        let response = router().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/crack/salted")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"algorithm":"md5_pass_salt","target":"00000000000000000000000000000000","salt":"s","candidates":[]}"#))
                .unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn bcrypt_search_endpoint_returns_match_and_enforces_candidate_limit() {
        let target = bcrypt::hash("hashcrypt-vector", 4).unwrap();
        let response = router().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/crack/bcrypt")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"target":"{target}","candidates":["wrong","hashcrypt-vector","later"]}}"#
                )))
                .unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "hashcrypt-vector");

        let oversized = vec!["x"; hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES + 1];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/bcrypt")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": oversized
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn md5crypt_search_endpoint_returns_match_and_enforces_candidate_limit() {
        let target = "$1$salt$qJH7.N4xYta3aEG/dfqo/0";
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/md5crypt")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": ["wrong", "password", "later"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "password");

        let oversized = vec!["x"; hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES + 1];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/md5crypt")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": oversized
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn sha512crypt_search_endpoint_returns_match_and_enforces_candidate_limit() {
        use sha_crypt::PasswordHasher;
        let target = sha_crypt::ShaCrypt::SHA512
            .hash_password_with_salt(b"hashcrypt-vector", b"api-salt")
            .unwrap();
        let target_text = target.as_str().to_string();
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/sha512crypt")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target_text,
                            "candidates": ["wrong", "hashcrypt-vector", "later"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "hashcrypt-vector");

        let oversized = vec!["x"; hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES + 1];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/sha512crypt")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target_text,
                            "candidates": oversized
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn phpass_search_endpoint_returns_match_and_enforces_candidate_limit() {
        let delimiter = char::from(36);
        let target = format!("{delimiter}P{delimiter}8ohUJ.1sdFw09/bMaAQPTGDNi2BIUt1");
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/phpass")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": ["wrong", "password", "later"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "password");

        let oversized = vec!["x"; hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES + 1];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/phpass")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": oversized
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn lm_search_endpoint_returns_match_and_enforces_candidate_limit() {
        let target = "e52cac67419a9a224a3b108f3fa6cb6d";
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/lm")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": ["wrong", "password", "later"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["matches"][0]["candidate"], "password");

        let oversized = vec!["x"; hashcrypt_rs::MAX_ADAPTIVE_CANDIDATES + 1];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/crack/lm")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "target": target,
                            "candidates": oversized
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn concurrent_pause_requests_are_serialized_and_persist_one_state() {
        let _data_dir = ScopedDataDir::new();
        let target = bcrypt::hash("password", 12).unwrap();
        let candidates = vec!["wrong".to_string(); 128];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithm": "bcrypt",
                            "target": target,
                            "candidates": candidates
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["id"].as_str().unwrap().to_string();

        // Both requests race for the same live job. The first transition wins;
        // the duplicate pause must observe Paused and return a conflict.
        let pause_request = || {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/jobs/{id}/pause"))
                .body(Body::empty())
                .unwrap()
        };
        let (first, second) = tokio::join!(
            router().oneshot(pause_request()),
            router().oneshot(pause_request())
        );
        let first = first.unwrap();
        let second = second.unwrap();
        let statuses = [first.status(), second.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::CONFLICT)
                .count(),
            1
        );

        let checkpoint = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(checkpoint.status(), StatusCode::OK);
        let body = to_bytes(checkpoint.into_body(), usize::MAX).await.unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["api_version"], 1);
        assert_eq!(envelope["backend"], "rust");
        let checkpoint = &envelope["checkpoint"];
        assert_eq!(checkpoint["total_candidates"], 128);
        assert_eq!(checkpoint["attempts"], checkpoint["next_index"]);

        let cancelled = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{id}/cancel"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cancelled.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn concurrent_resume_requests_leave_one_serialized_transition() {
        let _data_dir = ScopedDataDir::new();
        let target = bcrypt::hash("password", 12).unwrap();
        let candidates = vec!["wrong".to_string(); 128];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithm": "bcrypt", "target": target, "candidates": candidates
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["id"].as_str().unwrap().to_string();

        let paused = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{id}/pause"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paused.status(), StatusCode::OK);

        let resume = || {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/jobs/{id}/resume"))
                .body(Body::empty())
                .unwrap()
        };
        let (first, second) = tokio::join!(router().oneshot(resume()), router().oneshot(resume()));
        let statuses = [first.unwrap().status(), second.unwrap().status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1,
            "exactly one competing resume transition should succeed"
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::CONFLICT)
                .count(),
            1,
            "the duplicate resume should observe the updated state"
        );

        let status = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        let body = to_bytes(status.into_body(), usize::MAX).await.unwrap();
        let state: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(state["status"], "running");

        let cancel = || {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/jobs/{id}/cancel"))
                .body(Body::empty())
                .unwrap()
        };
        let (first_cancel, second_cancel) =
            tokio::join!(router().oneshot(cancel()), router().oneshot(cancel()));
        let cancel_statuses = [
            first_cancel.unwrap().status(),
            second_cancel.unwrap().status(),
        ];
        assert_eq!(
            cancel_statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1,
            "exactly one competing cancel transition should succeed"
        );
        assert_eq!(
            cancel_statuses
                .iter()
                .filter(|status| **status == StatusCode::CONFLICT)
                .count(),
            1,
            "the duplicate cancel should observe the cancelled state"
        );

        let final_status = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(final_status.status(), StatusCode::OK);
        let body = to_bytes(final_status.into_body(), usize::MAX)
            .await
            .unwrap();
        let final_state: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(final_state["status"], "cancelled");
    }

    #[tokio::test]
    async fn job_lifecycle_supports_pause_resume_cancel_and_checkpoints() {
        let _data_dir = ScopedDataDir::new();
        let target = bcrypt::hash("password", 12).unwrap();
        let candidates = vec!["wrong".to_string(); 128];
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "algorithm": "bcrypt",
                            "target": target,
                            "candidates": candidates
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["id"].as_str().unwrap();

        let paused = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{id}/pause"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paused.status(), StatusCode::OK);
        let body = to_bytes(paused.into_body(), usize::MAX).await.unwrap();
        let state: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(state["status"], "paused");

        let checkpoint_response = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(checkpoint_response.status(), StatusCode::OK);
        let body = to_bytes(checkpoint_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(envelope["api_version"], 1);
        assert_eq!(envelope["backend"], "rust");
        let checkpoint = &envelope["checkpoint"];
        assert_eq!(checkpoint["version"], JOB_CHECKPOINT_VERSION);
        assert!(checkpoint["next_index"].as_u64().unwrap() <= 128);
        assert_eq!(checkpoint["attempts"], checkpoint["next_index"]);
        assert_eq!(checkpoint["total_candidates"], 128);
        assert!(checkpoint.get("candidates").is_none());

        let resumed = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{id}/resume"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resumed.status(), StatusCode::OK);

        let cancelled = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{id}/cancel"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cancelled.status(), StatusCode::OK);
        let body = to_bytes(cancelled.into_body(), usize::MAX).await.unwrap();
        let state: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(state["status"], "cancelled");
    }

    #[tokio::test]
    async fn job_resume_continues_from_a_candidate_bound_checkpoint() {
        let _data_dir = ScopedDataDir::new();
        let target = hashcrypt_rs::digest_hex("sha256", b"password").unwrap();
        let candidates = vec!["wrong".to_string(), "password".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target,
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: 2,
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: None,
        };
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/jobs/resume")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "checkpoint": checkpoint,
                            "candidates": candidates
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let id = created["id"].as_str().unwrap().to_string();

        let mut final_state = serde_json::Value::Null;
        for _ in 0..50 {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/jobs/{id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            final_state = serde_json::from_slice(&body).unwrap();
            if final_state["status"] == "completed" || final_state["status"] == "failed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(final_state["status"], "completed");
        assert_eq!(final_state["attempts"], 2);
        assert_eq!(final_state["matched"], true);
        assert_eq!(final_state["matched_candidate"], "password");
    }

    #[tokio::test]
    async fn job_resume_rejects_persisted_match_without_candidate_plaintext() {
        let candidates = vec!["password".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: hashcrypt_rs::digest_hex("sha256", b"password").unwrap(),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: 1,
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: true,
            matched: None,
        };
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/jobs/resume")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "checkpoint": checkpoint,
                            "candidates": candidates
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn job_resume_rejects_checkpoint_candidate_mismatch() {
        let response = router().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/jobs/resume")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({
                    "checkpoint": {
                        "version": 1,
                        "algorithm": "sha256",
                        "target": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
                        "salt": null,
                        "next_index": 0,
                        "total_candidates": 1,
                        "attempts": 0,
                        "candidate_fingerprint": "not-the-supplied-list",
                        "matched": null
                    },
                    "candidates": ["wrong"]
                }).to_string()))
                .unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn checkpoint_validation_rejects_persisted_match_without_plaintext() {
        let candidates = vec!["first".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: 1,
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: true,
            matched: None,
        };
        let error = validate_checkpoint(&checkpoint, &candidates).unwrap_err();
        assert_eq!(error.0, StatusCode::CONFLICT);
    }

    #[test]
    fn checkpoint_validation_rejects_inconsistent_match_flag() {
        let candidates = vec!["first".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            hashlist: None,
            salt: None,
            next_index: 0,
            total_candidates: 1,
            attempts: 0,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: Some(hashcrypt_rs::HashMatch {
                algorithm: "sha256".to_string(),
                target: "00".repeat(32),
                candidate: "first".to_string(),
                candidate_index: 0,
            }),
        };
        let error = validate_checkpoint(&checkpoint, &candidates).unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn checkpoint_validation_accepts_unmatched_matching_candidate_list() {
        let candidates = vec!["first".to_string(), "second".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: 2,
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: None,
        };
        assert!(validate_checkpoint(&checkpoint, &candidates).is_ok());
    }

    #[test]
    fn checkpoint_validation_rejects_reordered_candidate_lists() {
        let original = vec![
            "first".to_string(),
            "second".to_string(),
            "third".to_string(),
        ];
        let reordered = vec![
            "second".to_string(),
            "first".to_string(),
            "third".to_string(),
        ];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: original.len(),
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&original).unwrap(),
            found: false,
            matched: None,
        };

        let error = validate_checkpoint(&checkpoint, &reordered).unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert!(error.1.contains("ordered candidate list"));
    }

    #[test]
    fn checkpoint_validation_rejects_tampered_progress_metadata() {
        let candidates = vec!["first".to_string(), "second".to_string()];
        let mut checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "00".repeat(32),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: candidates.len(),
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: None,
        };

        checkpoint.attempts = 0;
        let error = validate_checkpoint(&checkpoint, &candidates).unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert!(error.1.contains("progress metadata"));

        checkpoint.attempts = 1;
        checkpoint.next_index = checkpoint.total_candidates + 1;
        let error = validate_checkpoint(&checkpoint, &candidates).unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert!(error.1.contains("progress metadata"));
    }

    #[tokio::test]
    async fn shared_api_v1_contract_fixtures_match() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/api-v1-shared-contract.json"
        ))
        .unwrap();
        let hash = &fixture["hash"];
        let hash_request = serde_json::json!({
            "algorithm": hash["algorithm"],
            "value": hash["value"],
        });
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(hash_request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value, hash["response"]);

        let identify = &fixture["identify"];
        let identify_request = serde_json::json!({"hash": identify["hash"]});
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/identify")
                    .header("content-type", "application/json")
                    .body(Body::from(identify_request.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["input"], identify["hash"]);
        assert_eq!(value["candidates"][0], identify["candidate"]);
        assert!(value.get("best").is_none());

        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(fixture["invalid_hash"].to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], fixture["api_version"]);
        assert!(value["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn v1_formats_exposes_versioned_catalog_envelope() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/formats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["backend"], "rust");
        assert!(value["formats"]
            .as_array()
            .is_some_and(|items| !items.is_empty()));
    }

    #[tokio::test]
    async fn v1_hash_returns_versioned_digest_shape() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"algorithm":"SHA-256","value":"abc"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert_eq!(value["algorithm"], "sha256");
        assert_eq!(
            value["digest"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn v1_hash_requires_and_uses_salt_for_salted_formats() {
        let missing = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"algorithm":"md5_pass_salt","value":"alpha"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"algorithm":"md5_pass_salt","value":"alpha","salt":"pepper"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["algorithm"], "md5_pass_salt");
        assert_eq!(
            value["digest"],
            hashcrypt_rs::digest_hex("md5", b"alphapepper").unwrap()
        );
    }

    #[tokio::test]
    async fn v1_hash_rejects_adaptive_formats_and_unexpected_salts() {
        for payload in [
            r#"{"algorithm":"bcrypt","value":"alpha"}"#,
            r#"{"algorithm":"sha256","value":"alpha","salt":"pepper"}"#,
        ] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/hash")
                        .header("content-type", "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn v1_identify_returns_backend_neutral_digest_shape() {
        let response = router().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/identify")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"hash":"5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}"#))
                .unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value["input"],
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
        );
        assert_eq!(value["candidates"][0], "sha256");
        assert_eq!(value["ambiguous"], true);
        assert!(value.get("best").is_none());
    }

    #[tokio::test]
    async fn v1_errors_use_the_shared_json_envelope() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"algorithm":"unknown","value":"abc"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["api_version"], 1);
        assert!(value["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn v1_identify_rejects_non_hex_input() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/identify")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"hash":"not-a-digest"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn hash_endpoint_rejects_unsupported_algorithms() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hash")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"algorithm":"unknown","value":"abc"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn api_recovers_interrupted_job_checkpoint_after_server_restart() {
        // Serialize environment changes because the API resolves its durable DB
        // location through HASHCRYPT_DATA_DIR.
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let candidates = vec!["not-the-match".to_string(), "abc".to_string()];
        let checkpoint = JobCheckpoint {
            version: JOB_CHECKPOINT_VERSION,
            algorithm: "sha256".to_string(),
            target: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string(),
            hashlist: None,
            salt: None,
            next_index: 1,
            total_candidates: candidates.len(),
            attempts: 1,
            candidate_fingerprint: candidate_fingerprint(&candidates).unwrap(),
            found: false,
            matched: None,
        };
        let checkpoint_json = serde_json::to_string(&checkpoint).unwrap();
        let job_id = "hc-api-restart-recovery-test";
        let paused_job_id = "hc-api-paused-restart-recovery-test";

        {
            let connection = crate::db::open(None).unwrap();
            crate::db::save_job_snapshot(
                &connection,
                job_id,
                "running",
                &checkpoint.algorithm,
                &checkpoint.target,
                checkpoint.total_candidates,
                checkpoint.next_index,
                checkpoint.attempts,
                false,
                &checkpoint_json,
                None,
            )
            .unwrap();
            crate::db::save_job_snapshot(
                &connection,
                paused_job_id,
                "paused",
                &checkpoint.algorithm,
                &checkpoint.target,
                checkpoint.total_candidates,
                checkpoint.next_index,
                checkpoint.attempts,
                false,
                &checkpoint_json,
                None,
            )
            .unwrap();
        }

        // Simulate a fresh process: the persisted row remains, but the
        // process-local job registry has no corresponding entry.
        job_store().lock().await.remove(job_id);

        let listed = router()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/jobs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        let listed_body = to_bytes(listed.into_body(), usize::MAX).await.unwrap();
        let listed_json: serde_json::Value = serde_json::from_slice(&listed_body).unwrap();
        let persisted = listed_json["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == job_id)
            .expect("persisted job appears in API history");
        assert_eq!(persisted["status"], "interrupted");
        assert_eq!(persisted["progress"]["completed"], 1);
        let paused_persisted = listed_json["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == paused_job_id)
            .expect("paused persisted job appears in API history");
        assert_eq!(paused_persisted["status"], "interrupted");

        // The legacy aliases must expose the same restart state as v1.
        let legacy_listed = router()
            .oneshot(
                Request::builder()
                    .uri("/api/jobs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy_listed.status(), StatusCode::OK);
        let legacy_listed_body = to_bytes(legacy_listed.into_body(), usize::MAX)
            .await
            .unwrap();
        let legacy_listed_json: serde_json::Value =
            serde_json::from_slice(&legacy_listed_body).unwrap();
        let legacy_paused = legacy_listed_json["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == paused_job_id)
            .expect("legacy job history includes the paused snapshot");
        assert_eq!(legacy_paused["status"], "interrupted");

        let legacy_detail = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/jobs/{paused_job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy_detail.status(), StatusCode::OK);
        let legacy_detail_body = to_bytes(legacy_detail.into_body(), usize::MAX)
            .await
            .unwrap();
        let legacy_detail_json: serde_json::Value =
            serde_json::from_slice(&legacy_detail_body).unwrap();
        assert_eq!(legacy_detail_json["status"], "interrupted");

        let paused_detail = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{paused_job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paused_detail.status(), StatusCode::OK);
        let paused_detail_body = to_bytes(paused_detail.into_body(), usize::MAX)
            .await
            .unwrap();
        let paused_detail_json: serde_json::Value =
            serde_json::from_slice(&paused_detail_body).unwrap();
        assert_eq!(paused_detail_json["status"], "interrupted");

        let stale_control = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/jobs/{paused_job_id}/resume"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_control.status(), StatusCode::CONFLICT);
        let stale_control_body = to_bytes(stale_control.into_body(), usize::MAX)
            .await
            .unwrap();
        let stale_control_json: serde_json::Value =
            serde_json::from_slice(&stale_control_body).unwrap();
        assert!(stale_control_json["error"]
            .as_str()
            .unwrap()
            .contains("load its checkpoint"));

        let detail = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(detail.status(), StatusCode::OK);
        let detail_body = to_bytes(detail.into_body(), usize::MAX).await.unwrap();
        let detail_json: serde_json::Value = serde_json::from_slice(&detail_body).unwrap();
        assert_eq!(detail_json["status"], "interrupted");
        assert_eq!(detail_json["next_index"], 1);
        assert_eq!(detail_json["total_candidates"], 2);

        let checkpoint_response = router()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/jobs/{job_id}/checkpoint"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(checkpoint_response.status(), StatusCode::OK);
        let checkpoint_body = to_bytes(checkpoint_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let checkpoint_envelope: serde_json::Value =
            serde_json::from_slice(&checkpoint_body).unwrap();
        assert_eq!(checkpoint_envelope["api_version"], 1);
        assert_eq!(checkpoint_envelope["backend"], "rust");
        let recovered_checkpoint: JobCheckpoint =
            serde_json::from_value(checkpoint_envelope["checkpoint"].clone()).unwrap();
        assert_eq!(recovered_checkpoint.next_index, 1);
        assert_eq!(
            recovered_checkpoint.candidate_fingerprint,
            checkpoint.candidate_fingerprint
        );

        let resume_payload = serde_json::json!({
            "checkpoint": recovered_checkpoint,
            "candidates": candidates,
        });
        let resumed = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/jobs/resume")
                    .header("content-type", "application/json")
                    .body(Body::from(resume_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resumed.status(), StatusCode::OK);
        let resumed_body = to_bytes(resumed.into_body(), usize::MAX).await.unwrap();
        let resumed_json: serde_json::Value = serde_json::from_slice(&resumed_body).unwrap();
        assert_eq!(resumed_json["api_version"], 1);
        assert_eq!(resumed_json["backend"], "rust");
        let resumed_id = resumed_json["id"]
            .as_str()
            .expect("resumed job id")
            .to_string();
        assert_eq!(resumed_json["total_candidates"], 2);

        // Wait until the worker has durably written its terminal snapshot
        // before restoring the environment used to resolve the database path.
        let mut terminal_snapshot = None;
        for _ in 0..100 {
            let id = resumed_id.clone();
            let row = tokio::task::spawn_blocking(move || {
                let connection = crate::db::open(None).unwrap();
                crate::db::get_job_history(&connection, &id).unwrap()
            })
            .await
            .unwrap();
            if row.as_ref().is_some_and(|item| item.status == "completed") {
                terminal_snapshot = row;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            terminal_snapshot.is_some(),
            "resumed worker persisted its completed state"
        );

        // Restore process environment after the background worker is finished.
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }
    #[tokio::test]
    async fn v1_job_list_reports_live_progress_and_marks_only_stale_snapshots_interrupted() {
        let _guard = lock_env();
        let directory = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("HASHCRYPT_DATA_DIR");
        std::env::set_var("HASHCRYPT_DATA_DIR", directory.path());

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let live_id = format!("live-progress-{nonce}");
        let stale_id = format!("stale-progress-{nonce}");
        {
            let connection = crate::db::open(None).unwrap();
            crate::db::save_job_snapshot(
                &connection,
                &live_id,
                "running",
                "sha256",
                "target-live",
                2,
                1,
                1,
                false,
                "{}",
                None,
            )
            .unwrap();
            crate::db::save_job_snapshot(
                &connection,
                &stale_id,
                "running",
                "sha256",
                "target-stale",
                2,
                1,
                1,
                false,
                "{}",
                None,
            )
            .unwrap();
        }

        let live_job = JobRecord {
            algorithm: "sha256".to_string(),
            target: "target-live".to_string(),
            salt: None,
            candidates: vec!["first".to_string(), "second".to_string()],
            candidate_fingerprint: String::new(),
            next_index: 1,
            attempts: 1,
            elapsed_sec: 0.01,
            started_at: Instant::now() - Duration::from_secs(2),
            attempts_at_start: 0,
            matched: None,
            targets: Vec::new(),
            pending_targets: Arc::new(Vec::new()),
            matches: Vec::new(),
            status: JobStatus::Running,
            persistence_pending: false,
            in_flight: false,
            error: None,
        };
        job_store().lock().await.insert(live_id.clone(), live_job);

        let response = list_persisted_jobs_v1().await.unwrap().0;
        let live = response
            .jobs
            .iter()
            .find(|job| job.id == live_id)
            .expect("live job remains in the active state");
        assert_eq!(live.status, "running");
        assert_eq!(live.progress.completed, 1);
        assert_eq!(live.progress.total, 2);
        assert!(live.elapsed_seconds.is_some_and(|value| value >= 2.0));
        assert!(live
            .rate_per_second
            .is_some_and(|value| (value - 0.5).abs() < 0.05));
        assert!(live
            .eta_seconds
            .is_some_and(|value| (2..=3).contains(&value)));

        let stale = response
            .jobs
            .iter()
            .find(|job| job.id == stale_id)
            .expect("stale job remains visible for checkpoint recovery");
        assert_eq!(stale.status, "interrupted");
        assert_eq!(stale.elapsed_seconds, None);
        assert_eq!(stale.rate_per_second, None);
        assert_eq!(stale.eta_seconds, None);

        job_store().lock().await.remove(&live_id);
        match previous {
            Some(value) => std::env::set_var("HASHCRYPT_DATA_DIR", value),
            None => std::env::remove_var("HASHCRYPT_DATA_DIR"),
        }
    }
}
