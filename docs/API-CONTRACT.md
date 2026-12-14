# HashCrypt API Contract

**Status:** compatibility baseline and migration specification  
**Scope:** Python Flask dashboard and Rust Axum API  
**Version:** 1 (incrementally implemented; see shipped endpoints below)

This document records the API shapes currently implemented on `main` and defines the compatibility rules for the next frontend integration. It does not claim that both backends already expose identical endpoints.

## 1. Backend selection and compatibility

- The Python Flask dashboard is the feature-rich legacy dashboard API. Its routes are mostly unversioned and several write operations use form fields.
- The Rust service exposes a JSON API under `/api`, including asynchronous jobs and durable job metadata.
- Both services expose `GET /healthz` and `GET /api/formats`, but response fields are not identical.
- Existing routes and payloads are compatibility surfaces. Do not silently rename fields, change content types, or change status semantics while adding a frontend.
- A future frontend should use a backend adapter. It must not infer capabilities from a backend name alone; use the format catalog and explicit capability fields.

### Browser backend adapter

The dashboard now loads `hashcrypt/static/backend-adapter.js` before its main script. It exposes `HashCryptBackend.createBackendAdapter({ baseUrl, token, fetchImpl })` and uses the versioned v1 contract for shared operations plus explicitly documented legacy Python-only bridges:

- `getFormats()` normalizes the Python and Rust format catalogs while preserving each format's explicit capability flags.
- `identify(hash)` uses the shared raw-hex identification shape.
- `hash(algorithm, value, salt?)` uses the shared digest endpoint.
- `getJobs()` reads the normalized read-only job envelope.
- `getPythonSession()` and `getPythonSessionCheckpoint()` read the legacy Python dashboard's safe live metrics and validated checkpoint metadata; `controlPythonSession(action)` bridges its same-origin pause/resume/stop/resume-checkpoint routes.
- `estimatePythonSession(options)` posts the single-target hash, selected/auto-detected algorithm, charset, candidate lengths and budget to the legacy Python `POST /estimate` route. Its validated response is authoritative for total candidates, ambiguous algorithm counts and backend warning thresholds. This endpoint is Python-only; Rust UI does not imply Python estimate support.
- `runBenchmark(algorithms, seconds, backend)` calls Python's bounded legacy `POST /benchmark` or Rust's versioned `POST /api/v1/benchmark` endpoint according to the explicitly selected backend. Both return synthetic digest throughput without writing audit history.
- `getReports(days)` validates the shared 7/30/90-day analytics envelope from either backend.

The dashboard uses the shared adapter for the server-authoritative format catalog, hash analysis, capability-gated Audit Jobs, Audit History, and persistent Wordlists. Rust exposes job lifecycle operations through explicit capability flags; Python currently advertises list-only job reads and retains its legacy single-job dashboard workflow. The adapter can be configured with a different API origin and an in-memory bearer token; credentials must not be persisted in browser storage or embedded in static assets. The adapter does not infer feature support from the backend label.

## 2. Current route inventory

### Versioned compatibility endpoint now implemented

| Method | Path | Purpose | Shared request/response |
|---|---|---|---|
| GET | `/api/v1/formats` | Read the server-authoritative format catalog through a versioned envelope | Response: `{api_version: 1, backend: string, formats: Format[]}`. The catalog entries preserve backend capability metadata; do not assume capability parity solely from matching names. |
| POST | `/api/v1/hash` | Compute a raw or explicit pass/salt digest | Request: `{algorithm: string, value: string, salt?: string}`; response: `{api_version: 1, algorithm: string, digest: string}`. Both backends enforce 65,536-byte input and 1,024-byte salt bounds; adaptive/LM formats are not included in this endpoint. |
| POST | `/api/v1/mutate` | Expand bounded dictionary mutation rules (Python and Rust) | Request: `{words: string[], rules: string[], max_candidates?: number}`; response: `{api_version: 1, rules: string[], candidate_count: number, candidates: string[]}`. Both backends limit input to 10,000 words / 1 MiB, each word to 256 UTF-8 bytes, output to 50,000 candidates / 8 MiB. Python uses the same rule set and response envelope as Rust. Rules: `capitalize`, `upper`, `lower`, `leetspeak`, `append-digits`, `append-years`, `all`. |
| POST | `/api/v1/identify` | Identify raw hexadecimal digests on both backends; Python additionally recognizes high-confidence structured signatures through its legacy identifier, while Rust remains raw-hex-only | Request: `{hash: string}`; success response remains `{input: string, candidates: string[], ambiguous: boolean}`. Python rejects empty, non-printable, or over-16,384-character input to accommodate supported encoded captures such as Kerberos AS-REP. Rust remains raw-hex-only and retains a 512-character maximum. Python accepts non-hex input only when it matches a recognized structural signature; unknown or malformed signatures return HTTP 400. A 32-hex:`32-hex` string is reported as both Joomla salted-MD5 and NTLM hash-pair candidates (`ambiguous: true`); generic PBKDF2 MCF likewise returns its three possible digest variants as ambiguous. |

The identifier response reports recognition, not proof that a candidate search can run. Python's `/api/v1/identify` maps recognized structured signatures to catalog IDs (including yescrypt, Apache APR1, SCRAM-SHA-256, MS Cache 2/DCC2, MySQL 4.1+, NTLM hash pairs, bcrypt, LM, NTLM, PBKDF2 variants, and both compact and full checksum/encrypted-data Kerberos AS-REP captures). The UI must retain each catalog entry's `candidate_search` distinction and show `Identification only` when the selected Python backend can recognize but cannot verify candidates. Rust's v1 identifier currently accepts raw hexadecimal digests only; the Rust UI placeholder and HTTP 400 response make that limitation explicit. Shared API-v1 fixtures continue to cover the backend-neutral raw-digest response; Python-specific structured-signature behavior has additional self-tests and live-browser coverage.

Format catalog capability fields are authoritative: `supports_hashing` indicates digest generation, `identifiable` indicates that the selected backend's identifier can recognize the format, `candidate_search` indicates candidate verification/search, `supports_hashlist` indicates multi-target list support, `hashlist_target_limit` reports the maximum number of targets accepted by hashlist mode, and `candidate_limit` reports a bounded candidate-list ceiling when one applies. These are independent capabilities and limits; clients must not infer one from another. Python's catalog includes explicit `mode: "identify"` entries for yescrypt, Kerberos 5 TGS-REP/AS-REP, Apache APR1, SCRAM-SHA-256, MS Cache 2 (DCC2), MySQL 4.1+, and NTLM hash-pair signatures. Those entries set `identifiable: true` and all hashing, candidate-search, and hashlist capabilities to false. Python's salted formats are searchable when explicitly selected but are not individually distinguishable by the generic identifier. Rust marks only raw digest formats as identifiable through its digest-shape identifier; salted, adaptive, and encoded formats remain explicitly non-identifiable there. The frontend adapter normalizes and preserves this field. Python supports single-format salted hashlists (up to 100,000 targets) but does not support adaptive hashlists; its mixed hashlist route excludes externally salted and adaptive formats. Rust supports salted and adaptive hashlists, with 128-target ceilings for both; adaptive formats also cap candidate lists at 128, while salted candidate search is capped at 250,000 candidates. Ordinary digest hashlists are capped at 100,000 targets in both backends. A format may be candidate-search capable without supporting digest generation or hashlist mode; clients must honor each field independently. Unsupported additional encoded formats remain unavailable in Rust until their implementation and tests land.
| GET, POST | `/api/v1/jobs` | Read normalized job history or create a Rust single-target search job | GET response: `{api_version: 1, backend: string, capabilities: {read, read_detail, create, pause, resume, cancel, checkpoint, discard_checkpoint}, jobs: Job[]}`. Rust job rows include `target_count` and `matched_count` (single-target jobs report 1/0 or 1/1); live records also include `elapsed_seconds`, `rate_per_second`, and `eta_seconds`. The server combines process-local live records with durable snapshots so only jobs absent from the current process are reported as `interrupted`. POST request: `{algorithm: string, target: string, salt?: string, candidates: string[], rules?: string[], max_candidates?: number}`; response: `{api_version: 1, backend: "rust", id, status, total_candidates}`. For all eight explicit salted formats (MD5, SHA-1, SHA-256 and SHA-512 with password+salt or salt+password ordering), `salt` is required as a separate non-empty value (maximum 1,024 bytes); the selected algorithm determines the concatenation order during candidate verification. Optional mutation rules are expanded server-side before the worker starts (1–10,000 input words, 256 bytes per word, 1 MiB input, 50,000 expanded-candidate ceiling, 8 MiB output). Response `total_candidates` reports the expanded list size. The checkpoint fingerprint binds the expanded ordered list; resume requires that exact expanded list, not the original words/rules. Python supports job-list GET only (`read: true`, `read_detail: false`) and advertises `create: false` for the generic Rust-style job lifecycle. The adapter rejects a wrong API version or backend. |
| POST | `/api/v1/jobs/hashlist` | Create a Rust asynchronous multi-target hashlist job | Request: `{hashlist_wordlist_id: string, wordlist_id: string, default_algorithm?: string}`; response: `{api_version: 1, backend: "rust", id, status, total_candidates, target_count}`. Both IDs must refer to different saved files in the private wordlist library; filesystem paths and inline candidate data are not accepted. The hashlist parser accepts prefixed mixed-format targets and optional default format. Ordinary hashlists allow up to 100,000 targets; salted lists allow up to 128 targets; adaptive and encoded lists allow up to 128 targets and 128 candidates. Candidate wordlists are bounded to 250,000 entries, 10 MiB source content, and 4 KiB per entry. The adapter rejects a wrong API version or backend. |
| GET | `/api/v1/jobs/:id` | Read live or persisted job status | Rust returns ID, status, algorithm, progress, attempts, match flag, `target_count`, `matched_count`, and error, plus live `elapsed_seconds`, `rate_per_second`, and `eta_seconds` metrics for jobs still active in the current process. The rate is derived from candidates completed since the worker started; ETA is absent when a reliable positive rate is unavailable or the job is not actively progressing. If the job is no longer in the process-local registry, the API reads its durable snapshot and reports it as `interrupted`; recovered candidate plaintext is not returned and live timing/rate/ETA metrics are `null`. |
| POST | `/api/v1/jobs/:id/:action` | Control a job active in this server process | Actions: `pause`, `resume`, `cancel`; returns the updated live job status. If the ID exists only in persisted history after a restart, the API returns HTTP 409 Conflict and directs the client to load the checkpoint and use the dedicated resume endpoint. Unknown IDs return 404. |
| GET | `/api/v1/jobs/:id/checkpoint` | Read a Rust job checkpoint | Returns `{api_version: 1, backend: "rust", checkpoint: {...}}`. Single-target checkpoints retain the original target fields. Hashlist checkpoints use `algorithm: "hashlist"` and serialize the canonical target list plus per-target candidate indexes in the `target` metadata field; recovered candidate plaintext is never embedded. Partial hashlist matches remain resumable. The adapter rejects a wrong API version or backend. |
| POST | `/api/v1/jobs/:id/checkpoint/discard` | Discard a Rust job's durable checkpoint and remove its row from Audit Jobs | No request body; returns `{api_version: 1, backend: "rust", id, discarded}`. Requires the Rust-only `discard_checkpoint` capability. Returns HTTP 409 while the job is active or its terminal snapshot is still being persisted. Repeated requests are idempotent (`discarded: false` when absent). The operation removes only the `async_jobs` snapshot and its idempotency marker; the independent Audit History row is retained. Successful responses are `no-store`. Python advertises `discard_checkpoint: false` because its session checkpoint has a separate operation. |
| POST | `/api/v1/jobs/resume` | Resume work from a validated checkpoint as a new job | Request: `{checkpoint: JobCheckpoint, candidates: string[]}`; response: `{api_version: 1, backend: "rust", id, status, total_candidates, target_count?}`. The exact original candidate values and order are required; the candidate fingerprint is validated before work resumes. For hashlist checkpoints, the server also validates canonical target identities, candidate indexes, and each previously recorded match before continuing. The resumed work receives a new job ID. Resume is snapshot-based and does not require the original `async_jobs` row to remain present: deleting the durable server-side checkpoint cannot revoke a copy already fetched and retained by a client; concurrent resume/discard requests can both succeed when resume supplies that valid client-held snapshot. Discard removes the server copy and its idempotency marker only. The adapter rejects a wrong API version or backend. |
| GET | `/api/v1/reports` | Read bounded audit analytics | Optional `days` query accepts only 7, 30, or 90; returns `{api_version: 1, backend, report: {days, from, to, algorithms, daily}}` with a gap-filled UTC daily series and all-time per-algorithm aggregates. Responses are `no-store`. |
| GET | `/api/v1/session` | Read safe live metrics for the legacy Python dashboard session | Returns `{api_version: 1, backend: "python", session: {status, algorithm, mode, progress, attempts, elapsed_seconds, rate_per_second, eta_seconds, workers, found, target_count, match_count, error}}`. Target hashes, salts, candidate lists, recovered plaintext, and match contents are excluded. Responses are `no-store`. |
| POST | `/api/v1/session/start` | Start a bounded single-target Python audit from Astro | Request: `{hash, algorithm?, wordlist_id?, charset?, salt?, salt_pos?, threads?, min_length?, max_length?, max_candidates?, rules?}`. Python encoded `hash` values are printable and bounded to 16,384 characters; raw hexadecimal targets remain capped at 512 characters. `salt_pos` accepts `append` or `prepend` and defaults to `append`; the Astro form exposes this choice for single-target and hashlist sessions. Supply either an opaque saved `wordlist_id` or a non-empty brute-force `charset`; raw filesystem paths are never accepted. The wordlist ID is resolved only inside private dashboard upload storage. Returns HTTP 202 with `{api_version: 1, backend: "python", started: true, state: "queued"}`; validation failures use the versioned error envelope. |
| POST | `/api/v1/session/hashlist/start` | Start a bounded multi-target Python hashlist audit from Astro | Request: `{hashlist_wordlist_id, wordlist_id, algorithm?, salt?, salt_pos?, rules?}`. Both IDs must be different opaque saved-file identifiers resolved only inside private dashboard upload storage. Supports mixed-format targets and the existing Python salted single-format path; adaptive hashlist mode remains unsupported. Returns HTTP 202 with `{api_version: 1, backend: "python", started: true, state: "queued", target_count, algorithms}`. The existing Python session pause/resume/stop/checkpoint controls continue to apply. |
| GET | `/api/v1/session/checkpoint` | Read validated Python checkpoint metadata | Returns `{api_version: 1, backend: "python", checkpoint: {available, phase, next_index, algorithm, algorithm_index?}}`; never returns stored paths or candidate contents. Responses are `no-store`. |
| POST | `/api/v1/session/checkpoint/discard` | Discard the saved Python live-session checkpoint | No request body. Returns `{api_version: 1, backend: "python", discarded: boolean}` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Returns HTTP 409 while the session is starting, running, stopping, or paused; an absent checkpoint is an idempotent `discarded: false` result. The Astro action requires explicit confirmation and refreshes checkpoint state after success. |
| GET | `/api/v1/history` | Read filtered audit history | Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Query filters are shared by Python and Rust: `algo` accepts canonical names/aliases (or `all`); `status` accepts `all`, `recovered`, or `failed` case-insensitively; `q` is a trimmed, case-insensitive target substring up to 128 characters; `from`/`to` are trimmed `YYYY-MM-DD` inclusive UTC day bounds; `limit` is 1–100; `offset` is 0–1,000,000 (default 0) for descending-ID pagination. Responses echo both `limit` and `offset`. Unknown algorithms and invalid filters return HTTP 400. Returns safe rows and all-time aggregate stats; the stats are not narrowed by the filters. Plaintext is omitted by default. |
| POST | `/api/v1/history/clear` | Clear audit history and cached wordlist statistics | No request body. Returns `{api_version: 1, backend, sessions_deleted, wordlists_deleted}` with `Cache-Control: no-store`. Returns HTTP 409 while a job is queued, running, or paused. The operation is transactional and does not delete saved wordlist files. |
| GET | `/api/v1/history/export` | Export filtered audit history | Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Algorithm/status/query/date filters use the same normalization as history reads. `limit` is bounded to 1–1,000 (default 1,000); Astro CSV/JSON downloads always request 1,000 independently of the table page-size. This is a deliberately bounded latest-first snapshot, not an offset-paginated export; the History table remains separately offset-paginated. The UI discloses the 1,000-record ceiling and recommends filters for older/specific records. Returns a versioned envelope; plaintext is omitted unless explicitly requested with a valid unlock session. |
| POST | `/api/v1/history/unlock` | Unlock encrypted audit plaintext in memory | Request: `{passphrase: string}`; returns `{api_version, backend, unlocked, session_token, expires_in_seconds}`. Session tokens expire after 15 minutes of inactivity, are memory-only, and are not written to SQLite. Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. |
| POST | `/api/v1/history/lock` | Revoke the current in-memory history unlock session | Requires `X-HashCrypt-Unlock-Token`; returns `{api_version, backend, locked}` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. |

All v1 validation failures use the JSON envelope `{api_version: 1, error: string}` on both backends. The shipped v1 endpoints are listed above. `/api/v1/mutate` is implemented by both Python and Rust with matching request/response fields, rule names, and bounded input/output limits. Rust asynchronous job creation also accepts optional `rules` and `max_candidates`, expands candidates before checkpoint fingerprinting, and persists only the expanded candidate fingerprint/metadata; resume therefore requires the exact expanded ordered list. Rust exposes its existing job lifecycle handlers through the versioned `/api/v1/jobs...` routes while retaining the original `/api/jobs...` aliases for compatibility. A job whose snapshot is recovered from SQLite after a server restart is reported as `interrupted`, including a job that was previously `queued`, `running`, or `paused`: its former worker and in-memory candidate list no longer exist. Detail and checkpoint reads remain available for such jobs. Per-job control actions require a live in-process job; for a persisted-only job they return HTTP 409 Conflict with guidance to load the checkpoint and call `/api/v1/jobs/resume` with the exact original ordered candidate list. Resume creates a new job ID rather than reattaching the old worker. Python advertises list-only generic job reads (`read_detail: false`, `create: false`) rather than the Rust-style per-job lifecycle, but Astro can start both bounded single-target sessions through `POST /api/v1/session/start` and multi-target hashlist sessions through `POST /api/v1/session/hashlist/start`. Both accept opaque saved-wordlist IDs instead of filesystem paths. The Python session panel displays safe target/match counts and retains the existing same-origin pause/resume/stop/checkpoint controls. Rust exposes single-target creation through `POST /api/v1/jobs` and multi-target hashlist creation through `POST /api/v1/jobs/hashlist`; hashlist checkpoints persist target identities and candidate indexes without candidate plaintext, and resume verifies the original candidate fingerprint and prior matches. Clients must gate each operation using explicit capability flags and must not assume generic job-lifecycle parity between backends.

### Shared routes

| Method | Path | Python Flask | Rust Axum | Notes |
|---|---|---|---|---|
| GET | `/healthz` | Yes | Yes | Python returns `{status}`; Rust returns `{status, backend}`. |
| GET | `/api/formats` | Yes | Yes | Both return a `formats` array; metadata differs. |
| POST | `/api/hash` | No | Yes | Legacy Rust-only JSON digest route; use the shared v1 route for new clients. |

### Python dashboard routes

| Method | Path | Purpose | Current request/response notes |
|---|---|---|---|
| POST | `/identify` | Identify a supplied hash | Accepts JSON `hash` or form `hash`; returns length, charset, best, crackable and candidate confidence data. |
| POST | `/estimate` | Estimate brute-force keyspace | Form fields; returns algorithms, keyspace, budget and warning metadata. |
| POST | `/crack` | Start a dashboard search | Form-based legacy operation; returns `{state: "running"}` on acceptance. |
| POST | `/hashlist` | Start hash-list search | Form-based legacy operation; returns running state and target metadata. |
| GET | `/status` | Read current dashboard job | Returns a dashboard snapshot including state, progress, percent and ETA when available. |
| POST | `/pause`, `/resume`, `/stop` | Control the current dashboard job | Single in-process dashboard job; pause/resume return state metadata, stop returns `{ok: true}`. |
| GET | `/checkpoint` | Inspect checkpoint availability | Legacy checkpoint response. |
| POST | `/resume-checkpoint`, `/discard-checkpoint` | Resume or discard saved dashboard checkpoint | Legacy checkpoint workflow. |
| GET | `/history` | Read audit history | Returns `{history, limit}`. |
| POST | `/history/clear` | Clear audit history | Returns `{ok: true, ...}` on success. |
| GET | `/stats`, `/reports` | Audit statistics and reports | Dashboard-specific response shapes. |
| POST | `/benchmark` | Run bounded Python benchmark | JSON `{algorithms?: string[], seconds?: number}`; accepts 1–8 algorithms and 0.05–2 seconds per algorithm, returns `{results, count, seconds, audit_saved: false}`, and does not write audit history. This route is not implemented by Rust. |

### Rust JSON API routes

| Method | Path | Purpose | Request/response |
|---|---|---|---|
| POST | `/api/v1/benchmark` | Run bounded Rust synthetic digest benchmark | JSON `{algorithms: string[], seconds: number}`; accepts 1–8 raw digest algorithms and 0.05–2 seconds per algorithm, returns `{api_version: 1, backend: "rust", results, count, seconds, audit_saved: false}`; runs off the async runtime, sets `Cache-Control: no-store`, and does not write audit history. Salted/adaptive/encoded formats are rejected. |
| POST | `/api/hash` | Compute a supported digest | JSON `{algorithm, value, salt?}`; returns `{algorithm, digest}`. |
| POST | `/api/identify` | Identify a hash | JSON `{value}`; returns identification metadata. |
| POST | `/api/crack/salted` | Search salted digest candidates | JSON `{algorithm, target, salt, candidates}`. |
| POST | `/api/crack/bcrypt` | Search bcrypt candidates | JSON `{target, candidates}`. |
| POST | `/api/crack/sha512crypt` | Search SHA-512crypt candidates | JSON `{target, candidates}`. |
| POST | `/api/crack/phpass` | Search PHPass candidates | JSON `{target, candidates}`. |
| POST | `/api/crack/lm` | Search LM candidates | JSON `{target, candidates}`. |
| GET, POST | `/api/jobs` | List or create asynchronous jobs | Creation JSON `{algorithm, target, salt?, candidates}`; returns job ID, status and candidate total. |
| GET | `/api/jobs/:id` | Read job state | Returns status, progress indexes, attempts, match flag and optional result/error. |
| POST | `/api/jobs/:id/pause`, `resume`, `cancel` | Control an asynchronous job | Returns the updated job status. |
| GET | `/api/jobs/:id/checkpoint` | Read a portable checkpoint | Returns versioned checkpoint metadata. |
| POST | `/api/jobs/resume` | Resume from a checkpoint | Requires checkpoint plus the exact candidate list bound to its fingerprint. |

Rust job creation is bounded (1–250,000 candidates; each candidate and total request size are limited). Adaptive formats use the smaller configured adaptive candidate cap. The API does not persist candidate-list plaintext in checkpoints.

## 3. Current differences that the adapter must handle

1. **Hash input naming:** Python dashboard identification uses `hash`; Rust identification uses `value`.
2. **Content type:** Python legacy search/estimate operations use form data; Rust operations use JSON.
3. **Job model:** Python dashboard exposes one in-process job through `/status`; Rust exposes ID-addressed asynchronous jobs through `/api/jobs`.
4. **Control vocabulary:** Python uses `/stop`; Rust uses per-job `/cancel`.
5. **Status vocabulary:** Python dashboard states include dashboard-specific values such as `idle`, `starting`, `running`, `paused`, `stopping`, `done` and `aborted`. Rust live job states include `queued`, `running`, `paused`, `completed`, `cancelled` and `failed`. Rust reports persisted-only jobs as `interrupted` after a server restart, because the worker and its process-local candidate list are gone. These must not be conflated without an explicit mapping.
6. **Format catalog:** Python includes a package `version` and per-format `base_algorithm` / `salt_position` where relevant. Rust includes `digest_length` and `supports_hashing`; it identifies the backend as Rust.
7. **Error responses:** All shipped `/api/v1/*` validation failures use `{api_version: 1, error: string}` on both backends. Legacy routes retain their existing response formats and are intentionally not rewritten by the v1 contract.

## 4. Canonical v1 contract for new frontend integration

The frontend adapter should normalize both backends to these client-side shapes. This is an adapter contract, not a claim that the servers already return these exact envelopes.

### Capabilities

```json
{
  "backend": "python",
  "version": "string-or-null",
  "formats": [
    {
      "name": "sha256",
      "label": "SHA-256",
      "family": "sha2",
      "mode": "digest",
      "candidate_search": true,
      "supports_hashing": true,
      "supports_hashlist": true,
      "hashlist_target_limit": 100000,
      "candidate_limit": null,
      "base_algorithm": null,
      "salt_position": null
    }
  ]
}
```

Optional values should be represented as `null` or omitted consistently by the adapter. Capability flags must come from the selected backend's catalog; do not manufacture support.

### Normalized job

```json
{
  "id": "backend-job-id",
  "backend": "rust",
  "status": "queued",
  "algorithm": "sha256",
  "progress": {
    "completed": 0,
    "total": 10,
    "percent": 0
  },
  "attempts": 0,
  "matched": false,
  "error": null
}
```

The adapter maps Python's single dashboard job and Rust persisted job snapshots to the same client-side shape only where underlying fields are available. An unavailable job ID, progress value, attempt count, match flag, or error remains `null`; do not fabricate one. Rust detail responses map `next_index` / `total_candidates` into normalized progress.

### Normalized error

```json
{
  "error": {
    "code": "request_failed",
    "message": "Human-readable explanation"
  }
}
```

The adapter may translate existing `{error: "..."}` payloads and plain-text Rust error bodies into this client-side shape while preserving the original HTTP status. Stable machine-readable server error codes are a later server-side enhancement.

## 5. Migration rules

- Keep legacy Python routes operational until the new frontend has been integrated and exercised against both backends.
- Introduce versioned routes only after request and response schemas are implemented and covered by tests; do not relabel existing routes as v1 prematurely.
- Keep the Rust job lifecycle as the preferred multi-job interface. Do not emulate durable multi-job semantics in the Python single-job dashboard.
- Never expose candidate plaintext in persisted checkpoints or audit metadata.
- Rust checkpoint resume validates the checkpoint version, progress counters, ordered-candidate fingerprint, and match-state consistency; a persisted matched checkpoint cannot be resumed because the recovered candidate is intentionally not stored. A persisted-only job is read-only through its original job ID: control actions return HTTP 409, and recovery starts a new job through `/api/v1/jobs/resume` after the caller supplies the exact original candidate list.
- Rust terminal async-job snapshots and their audit-history rows are committed atomically. An `async_job_audit_events` primary key makes retries idempotent; audit rows never contain recovered candidate plaintext.
- Keep candidate limits, request-size limits, local-host checks, same-origin protections and configured authentication in force.
- Frontend code must handle unavailable features explicitly and must not silently fall back to a weaker or unbounded search mode.

## 6. Source of truth

The implementation remains authoritative:
- `hashcrypt/webapp.py` — Python dashboard routes and response shapes.
- `rust/src/server.rs` — Rust JSON routes, job lifecycle and format catalog.
- `rust/src/db.rs` — durable Rust job metadata and checkpoint persistence.

Update this document alongside any API change that alters a listed route, field, status or security requirement.

## 7. Next compatibility milestone: jobs

The normalized job listing includes a required `capabilities` object with boolean `read` (list), `read_detail`, `create`, `pause`, `resume`, `cancel`, `checkpoint`, and `discard_checkpoint` fields. The adapter converts each available list/detail item into `{id, backend, status, algorithm, progress, attempts, matched, matched_candidate, error}`; unsupported or unavailable fields are `null`. Python advertises `read` for listing and `read_detail: false`; its legacy dashboard controls are deliberately not mislabeled as versioned per-job operations. Rust advertises create, status, live-process controls, checkpoint reads, and checkpoint-based resume. The pause/resume/cancel capability flags describe actions for jobs active in the current server process; they do not mean a persisted-only interrupted job can be controlled by its old ID after restart. Such jobs can be inspected and their checkpoint loaded, but control actions return HTTP 409. The recovery path is `/api/v1/jobs/resume` with the exact original ordered candidate list, and it creates a new job ID. The adapter rejects job-list responses that omit any capability flag, so the frontend can gate actions without guessing from the backend name. This is explicit capability reporting, not lifecycle parity.

### Canonical lifecycle status vocabulary

Normalized job rows use `queued`, `running`, `paused`, `completed`, `cancelled`, `interrupted`, or `failed`. `cancelled` means an explicit stop/cancel request; Python's internal `aborted` state is translated to `cancelled` by both `/api/v1/jobs` and `/api/v1/session`. `interrupted` is reserved for a persisted Rust job whose previous process-local worker no longer exists after a server restart. Python's intermediate `cancelling` session state remains visible while a stop request is being processed.

A cancelled Python session may still have a validated saved session checkpoint. Session status and checkpoint availability are independent: once inactive, the operator may resume that checkpoint or discard it explicitly. Cancellation never silently deletes the checkpoint. Rust job cancellation remains a per-job terminal state; persisted interrupted jobs are recovered by loading the job checkpoint and creating a new job through `/api/v1/jobs/resume` with the exact original ordered candidates.


## 8. Audit history read contract

Both Rust and Python expose `GET /api/v1/history` and `GET /api/v1/history/export` with the same filters. History reads are capped at 100 rows; exports are capped at 1,000. The response includes the encrypted-plaintext flag but omits plaintext by default, along with encrypted payloads, local wordlist paths, salts, and user notes.

Both backends expose `POST /api/v1/history/unlock` and `POST /api/v1/history/lock`. Unlock request bodies are capped at 8 KiB. Unlock verifies the supplied passphrase against the newest encrypted audit record, then issues an opaque in-memory session token. Sessions expire after 15 minutes of inactivity and are limited to 16 per process. The client sends the token in the `X-HashCrypt-Unlock-Token` header and must also request `include_plaintext=true`; otherwise plaintext remains omitted. The session token is never persisted. A configured `HASHCRYPT_ENCRYPTION_PASSPHRASE` remains an optional non-interactive unlock source for local deployments. Responses containing history are marked `Cache-Control: no-store`.

The frontend adapter normalizes both versioned backend responses to the same history-row shape and keeps unlock tokens only in adapter memory. Filtered JSON export uses the same explicit unlock opt-in. Both backends expose `POST /api/v1/history/clear`; the operation rejects queued, running, or paused jobs, transactionally deletes audit rows and cached wordlist statistics, and leaves saved wordlist files untouched. Astro requires an explicit browser confirmation and disables the action while jobs are active or history is unlocked.


## 9. Persistent wordlist library

Both backends expose the same v1 wordlist contract:

- GET /api/v1/wordlists returns {api_version, backend, wordlists}. Each list item contains an opaque 32-character hexadecimal id, sanitized display name, byte size, and usable-entry count. It never returns a host file-system path.
- POST /api/v1/wordlists accepts JSON {name, content} and returns HTTP 201 with {api_version, id, name, bytes, entries}.
- GET /api/v1/wordlists/{id} returns the selected list metadata and UTF-8 content. Content is returned only on explicit detail retrieval, not in the listing.
- DELETE /api/v1/wordlists/{id} deletes only the matching opaque identifier and returns HTTP 204.

Uploads are limited to 10 MiB, 250,000 usable entries, and 4 KiB per entry. Blank lines and comment lines beginning with # are ignored for entry counting. NUL bytes and empty lists are rejected. Storage is bounded to 1,000 files and 100 MiB, uses generated identifiers and sanitized display names, and stores files in the private application data dashboard_uploads directory with owner-only file and directory permissions on POSIX systems. File paths are never accepted as identifiers or returned to the browser. Both implementations share the same storage directory convention when configured with the same application data directory.

The frontend keeps a local import in memory until the operator explicitly chooses Save to server library. Saved entries can be listed, loaded into the audit form, and deleted. The server library remains scoped to the configured backend/application data directory; authentication and multi-user ownership remain deployment-level requirements.
