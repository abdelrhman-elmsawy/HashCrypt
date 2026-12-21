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
- `getJobs()` reads the normalized current-job list and backend capability flags. Python advertises its single-worker lifecycle; Rust advertises its multi-job asynchronous lifecycle.
- `getJob(id)`, `controlJob(id, action)`, `getJobCheckpoint(id)`, and `discardJobCheckpoint(id)` use ID-bound Jobs API routes whenever the selected backend advertises those capabilities.
- `getPythonSession()` and its checkpoint/control helpers use the Python Jobs API for current backends. For older Python releases that advertise list-only Jobs capabilities, the adapter falls back to the validated legacy Session endpoints and same-origin controls; the UI marks that compatibility path as lacking a stable job ID and disables Read Detail.
- `estimatePythonSession(options)` posts the single-target hash, selected/auto-detected algorithm, charset, candidate lengths and budget to the legacy Python `POST /estimate` route. Its validated response is authoritative for total candidates, ambiguous algorithm counts and backend warning thresholds. This endpoint is Python-only; Rust UI does not imply Python estimate support.
- `runBenchmark(algorithms, seconds, backend)` calls Python's bounded legacy `POST /benchmark` or Rust's versioned `POST /api/v1/benchmark` endpoint according to the explicitly selected backend. Both return synthetic digest throughput without writing audit history.
- `getReports(days)` validates the shared 7/30/90-day analytics envelope from either backend.

The dashboard uses the shared adapter for the server-authoritative format catalog, hash analysis, backend-specific job/session controls, Audit History, and persistent Wordlists. Python exposes create, list, per-job detail, pause, resume, cancel, checkpoint inspection, and checkpoint discard through the Jobs API while retaining one current worker per process. Rust exposes multiple asynchronous jobs and its own checkpoint semantics. The adapter gates each operation using the selected backend's capability flags and retains a narrow compatibility bridge for older list-only Python releases. It can be configured with a different API origin and an in-memory bearer token; credentials must not be persisted in browser storage or embedded in static assets. The adapter does not infer feature support from the backend label.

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
| GET, POST | `/api/v1/jobs` | List normalized job snapshots or create a single-target job | GET returns `{api_version: 1, backend, capabilities: {read, read_detail, create, pause, resume, cancel, checkpoint, discard_checkpoint}, jobs: Job[]}`. Python advertises all eight capabilities in the current implementation and exposes one current worker per process; it does not create concurrent Python workers or accept inline candidate arrays. Python POST request: `{hash, algorithm?, wordlist_id? | charset?, salt?, salt_pos?, threads?, min_length?, max_length?, max_candidates?, rules?}`; use an opaque saved `wordlist_id` or a non-empty bounded `charset`, never a filesystem path or inline candidate list. It returns HTTP 202 with `{api_version: 1, backend: "python", started: true, id, status: "queued", total_candidates}`. Rust POST retains its candidate-array contract: `{algorithm, target, salt?, candidates, rules?, max_candidates?}`; returns `{api_version: 1, backend: "rust", id, status, total_candidates}`. Rust candidate expansion, fingerprinting, and multi-job lifecycle behavior remain backend-specific. All successful reads and writes use no-store responses where job state is involved. |
| POST | `/api/v1/jobs/hashlist` | Create a bounded Python or Rust asynchronous hashlist job | Python request: `{hashlist_wordlist_id, wordlist_id, algorithm?, salt?, salt_pos?, rules?}`; both IDs are different opaque saved-file identifiers in the private wordlist library. Python supports mixed raw-format targets and its existing single-format salted hashlist path; adaptive hashlists remain unsupported. Response includes `{api_version: 1, backend: "python", started: true, id, status: "queued", total_candidates, target_count, algorithms}`. Rust uses the same saved-ID shape and supports its advertised raw, salted, adaptive, and encoded formats under the Rust-specific target/candidate ceilings (ordinary up to 100,000; salted up to 128; adaptive/encoded up to 128 targets and 128 candidates). Neither backend accepts client-supplied filesystem paths. |
| GET | `/api/v1/jobs/:id` | Read normalized per-job detail | Python returns safe detail for its current in-process worker or a validated server-owned checkpoint recovered after process restart (status `interrupted`). Only one Python job slot is exposed; completed history belongs in Audit History. Rust returns live or persisted detail, including target/match counts and timing metrics only while the worker is active. Both omit recovered plaintext and private candidate/wordlist contents, use no-store responses, and return 404 for unknown IDs. |
| POST | `/api/v1/jobs/:id/:action` | Control a job by its opaque ID | Actions are `pause`, `resume`, and `cancel`. Python ID-binds each action to its single worker: pause is valid only while running; resume is valid while paused or when the same ID owns a validated server-side checkpoint; cancel is valid only while the worker is active. Repeating cancel for the same job while cancellation is in progress or after it reaches `cancelled` is idempotent and returns HTTP 200 with the current job snapshot. Other invalid-state controls return HTTP 409; unknown IDs return 404. A checkpoint resume reuses the saved job ID and does not require candidate plaintext from the client. Rust retains per-job process-local control; a persisted-only Rust job after restart returns HTTP 409 and must use the Rust checkpoint resume endpoint. |
| GET | `/api/v1/jobs/:id/checkpoint` | Read checkpoint metadata for a specific job | Python returns validated server-owned metadata only: `{available, job_id, phase, next_index, total_candidates, algorithm, algorithm_index?}`; stored paths, target hashes, candidates, and recovered plaintext are excluded. A mismatched ID returns 404. Rust returns its versioned durable checkpoint snapshot; hashlist target identities and per-target candidate indexes are retained, while recovered candidate plaintext is never embedded. |
| POST | `/api/v1/jobs/:id/checkpoint/discard` | Discard a job checkpoint by matching ID | Python and Rust require the matching job ID and a terminal/idle lifecycle state; active Python sessions and active/persisting Rust jobs return HTTP 409. Python returns `{api_version: 1, backend: "python", id, discarded}`; repeated discard is idempotent. Rust also removes its durable `async_jobs` snapshot and idempotency marker but retains the independent Audit History row. All successful responses are no-store. |
| POST | `/api/v1/jobs/resume` | Resume work from a validated checkpoint as a new job | Request: `{checkpoint: JobCheckpoint, candidates: string[]}`; response: `{api_version: 1, backend: "rust", id, status, total_candidates, target_count?}`. The exact original candidate values and order are required; the candidate fingerprint is validated before work resumes. For hashlist checkpoints, the server also validates canonical target identities, candidate indexes, and each previously recorded match before continuing. The resumed work receives a new job ID. Resume is snapshot-based and does not require the original `async_jobs` row to remain present: deleting the durable server-side checkpoint cannot revoke a copy already fetched and retained by a client; concurrent resume/discard requests can both succeed when resume supplies that valid client-held snapshot. Discard removes the server copy and its idempotency marker only. The adapter rejects a wrong API version or backend. |
| GET | `/api/v1/reports` | Read bounded audit analytics | Optional `days` query accepts only 7, 30, or 90; returns `{api_version: 1, backend, report: {days, from, to, algorithms, daily}}` with a gap-filled UTC daily series and all-time per-algorithm aggregates. Responses are `no-store`. |
| GET | `/api/v1/session` | Legacy Python live-session metrics compatibility endpoint | Preserved for older clients and older Python backend releases. The current Astro frontend reads the normalized Python job snapshot from `GET /api/v1/jobs`; the legacy envelope remains safe and excludes target hashes, salts, candidates, recovered plaintext, and match contents. |
| POST | `/api/v1/session/start` | Legacy Python single-target create compatibility alias | The same bounded request shape is accepted by the canonical `POST /api/v1/jobs` endpoint. This route remains for older clients; current Astro uses the Jobs API and receives a stable job ID. |
| POST | `/api/v1/session/hashlist/start` | Legacy Python hashlist-create compatibility alias | The same saved-ID request shape is accepted by canonical `POST /api/v1/jobs/hashlist`. Current Astro uses the Jobs API and receives a stable job ID. |
| GET | `/api/v1/session/checkpoint` | Legacy Python session checkpoint metadata compatibility endpoint | Canonical per-job inspection is `GET /api/v1/jobs/:id/checkpoint`; this no-ID route remains for older clients only. Both expose validated metadata, never stored paths or candidate contents. |
| POST | `/api/v1/session/checkpoint/discard` | Legacy Python checkpoint-discard compatibility endpoint | Canonical ID-bound discard is `POST /api/v1/jobs/:id/checkpoint/discard`; this no-ID route remains for older clients only and retains the active-session guard. |
| GET | `/api/v1/history` | Read filtered audit history | Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Query filters are shared by Python and Rust: `algo` accepts canonical names/aliases (or `all`); `status` accepts `all`, `recovered`, or `failed` case-insensitively; `q` is a trimmed, case-insensitive target substring up to 128 characters; `from`/`to` are trimmed `YYYY-MM-DD` inclusive UTC day bounds; `limit` is 1–100; `offset` is 0–1,000,000 (default 0) for descending-ID pagination. Responses echo both `limit` and `offset`. Unknown algorithms and invalid filters return HTTP 400. Returns safe rows and all-time aggregate stats; the stats are not narrowed by the filters. Plaintext is omitted by default. |
| POST | `/api/v1/history/clear` | Clear audit history and cached wordlist statistics | No request body. Returns `{api_version: 1, backend, sessions_deleted, wordlists_deleted}` with `Cache-Control: no-store`. Returns HTTP 409 while a job is queued, running, or paused. The operation is transactional and does not delete saved wordlist files. |
| GET | `/api/v1/history/export` | Export filtered audit history | Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Algorithm/status/query/date filters use the same normalization as history reads. `limit` is bounded to 1–1,000 (default 1,000); Astro CSV/JSON downloads always request 1,000 independently of the table page-size. This is a deliberately bounded latest-first snapshot, not an offset-paginated export; the History table remains separately offset-paginated. The UI discloses the 1,000-record ceiling and recommends filters for older/specific records. Returns a versioned envelope; plaintext is omitted unless explicitly requested with a valid unlock session. |
| POST | `/api/v1/history/unlock` | Unlock encrypted audit plaintext in memory | Request: `{passphrase: string}`; returns `{api_version, backend, unlocked, session_token, expires_in_seconds}`. Session tokens expire after 15 minutes of inactivity, are memory-only, and are not written to SQLite. Successful responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. |
| POST | `/api/v1/history/lock` | Revoke the current in-memory history unlock session | Requires `X-HashCrypt-Unlock-Token`; returns `{api_version, backend, locked}` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. |

All v1 validation failures use the JSON envelope `{api_version: 1, error: string}` on both backends. The Python Jobs API now exposes create, list, detail, pause, resume, cancel, checkpoint inspect, and checkpoint discard through the same ID-based route family as Rust, while retaining Python's single-worker execution model. Python creation accepts an opaque saved wordlist ID or bounded brute-force charset (and saved hashlist/candidate IDs for hashlist mode); it never accepts inline candidate arrays or filesystem paths. Python's checkpoint remains server-owned and is bound to the original job ID; resuming it uses `POST /api/v1/jobs/:id/resume` without returning the candidate list to the browser. Older Python releases that advertise list-only Jobs capabilities remain supported through the legacy session compatibility routes below; the current Astro frontend uses the Jobs API whenever the full capability set is advertised. Rust remains a multi-job async backend with its own candidate-array/fingerprint resume contract. A current Python worker or checkpoint is represented as at most one Jobs snapshot; completed audit records and their results are retained in Audit History. Clients must gate every operation using advertised capabilities and must not infer multi-job support from the shared route names.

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

## 7. Python and Rust Jobs API lifecycle

The normalized job listing includes a required `capabilities` object with boolean `read` (list), `read_detail`, `create`, `pause`, `resume`, `cancel`, `checkpoint`, and `discard_checkpoint` fields. The current Python implementation advertises all eight capabilities for its single-worker lifecycle: create a bounded job from an opaque saved wordlist ID or charset, list it, read safe per-job detail, pause/resume/cancel by stable ID, inspect its server-owned checkpoint, and discard the matching checkpoint when inactive. Python does not accept inline candidate arrays and does not provide concurrent job workers. Its valid checkpoint can be reported as `interrupted` after process restart and resumed through the same job ID without returning candidates to the browser. Completed records remain in Audit History. Rust advertises a multi-job asynchronous lifecycle with its distinct candidate-array and checkpoint-fingerprint resume contract. A persisted-only Rust job after restart cannot be controlled by its old ID; load its checkpoint and resume with the exact original ordered candidate list, which creates a new job ID. The adapter gates every operation by the backend's advertised flags. Older Python releases that advertise list-only capabilities remain supported through the legacy Session API compatibility bridge. This is shared route naming with backend-specific lifecycle semantics, not identical worker models.

### Canonical lifecycle status vocabulary

Normalized job rows use `queued`, `running`, `paused`, `cancelling`, `completed`, `cancelled`, `interrupted`, or `failed`. `cancelled` means an explicit stop/cancel request; Python's internal `aborted` state is translated to `cancelled` and its transitional `stopping` state is translated to `cancelling`. `interrupted` can represent a Python checkpoint recovered after process restart or a persisted Rust job whose process-local worker no longer exists.

A cancelled Python job may still have a validated saved checkpoint. Job status and checkpoint availability are independent: once inactive, the operator may resume the matching job ID's checkpoint or discard it explicitly. Cancellation never silently deletes the checkpoint. Python checkpoint metadata remains server-owned and excludes target hashes, candidate lists, private paths, and recovered plaintext. Rust checkpoint recovery remains snapshot/fingerprint-based; a resumed Rust job receives a new ID.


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
