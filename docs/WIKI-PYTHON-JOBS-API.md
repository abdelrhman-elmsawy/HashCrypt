# Python Jobs API

**Status:** Implemented on `main`  
**API version:** v1  
**Scope:** Python single-worker lifecycle. Rust remains a separate multi-job asynchronous backend.

## Overview

The Python backend exposes the complete supported audit lifecycle through the versioned Jobs API. The current Python process manages **one active/current worker at a time**. It does not expose concurrent Python jobs. The Jobs API reports that worker (or a validated checkpoint recovered after restart); completed audit records remain available through Audit History.

The current Python Jobs capability response advertises:

| Capability | Available |
|---|---:|
| Read job list | Yes |
| Read job detail | Yes |
| Create job | Yes |
| Pause | Yes |
| Resume | Yes |
| Cancel | Yes |
| Inspect checkpoint | Yes |
| Discard checkpoint | Yes |

Clients must use the capability flags returned by `GET /api/v1/jobs`, rather than infer support from a route name.

## Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/jobs` | List the current Python job or a resumable checkpoint recovered after restart |
| POST | `/api/v1/jobs` | Create a bounded single-target Python audit |
| POST | `/api/v1/jobs/hashlist` | Create a Python hashlist audit from two saved-file IDs |
| GET | `/api/v1/jobs/:id` | Read the safe detail snapshot for one job |
| POST | `/api/v1/jobs/:id/pause` | Pause the identified running worker |
| POST | `/api/v1/jobs/:id/resume` | Resume the identified paused worker or its validated server-owned checkpoint |
| POST | `/api/v1/jobs/:id/cancel` | Request cancellation of the identified active worker |
| GET | `/api/v1/jobs/:id/checkpoint` | Inspect validated checkpoint metadata for the same job ID |
| POST | `/api/v1/jobs/:id/checkpoint/discard` | Discard the matching checkpoint when the worker is not active |

Successful Jobs reads and checkpoint writes use `Cache-Control: no-store`; safe JSON responses also set `X-Content-Type-Options: nosniff`.

## Create a single-target job

Python creation uses a hash target and either an opaque saved wordlist ID or a bounded brute-force character set. Raw filesystem paths and inline candidate arrays are not accepted.

Example request:

```json
{
  "hash": "<authorized-target>",
  "algorithm": "sha256",
  "wordlist_id": "<saved-wordlist-id>",
  "threads": 4,
  "max_candidates": 1000000,
  "rules": []
}
```

A brute-force configuration can use `charset`, `min_length`, and `max_length` instead of `wordlist_id`. Existing bounds remain enforced by the Python start handler. A successful create returns HTTP 202 and a stable 32-character lowercase hexadecimal `id`.

## Create a hashlist job

Both inputs must be distinct opaque identifiers for files already stored in the private wordlist library:

```json
{
  "hashlist_wordlist_id": "<saved-hashlist-id>",
  "wordlist_id": "<saved-candidate-wordlist-id>",
  "algorithm": "",
  "salt": "",
  "salt_pos": "append",
  "rules": []
}
```

Python supports mixed raw-format hash lists and its existing single-format salted hashlist workflow. Adaptive hashlist mode is not advertised. Rust supports a different and broader set of async hashlist formats and limits; clients must use the selected backend's format catalog and limits.

## Read and lifecycle controls

`GET /api/v1/jobs` returns a normalized snapshot with `id`, `status`, `algorithm`, `mode`, `progress`, `attempts`, elapsed time, rate, ETA, target/match counts, and a sanitized error when relevant.

`GET /api/v1/jobs/:id` returns the same safe view with detail metadata such as `next_index` and `total_candidates`. Unknown or mismatched IDs return HTTP 404.

Supported states include:

- `queued`: accepted and starting.
- `running`: worker is executing.
- `paused`: worker is paused and can be resumed.
- `cancelling`: cancellation was requested.
- `completed`: worker completed.
- `cancelled`: worker stopped.
- `failed`: worker failed.
- `interrupted`: a validated checkpoint was recovered after process restart.

Pause is valid only for the matching running worker. Resume is valid for the matching paused worker or a matching checkpoint. Cancel is valid only while that worker is active; repeating cancel for the same job while cancellation is in progress or after it reaches `cancelled` is idempotent and returns HTTP 200 with the current job snapshot. Other unsupported state transitions return HTTP 409; unknown IDs return HTTP 404.

## Checkpoints and recovery

Python checkpoints are **server-owned**. The browser receives validated metadata only; it does not receive the saved target, candidate list, private file paths, recovered plaintext, or checkpoint configuration.

The checkpoint is bound to its stable job ID and validated against the saved input files and their signatures before it is listed or resumed. After a process restart, a valid saved checkpoint is represented by one `interrupted` job snapshot. Resume uses `POST /api/v1/jobs/:id/resume`; it does not upload the original candidate list. A mismatched job ID cannot inspect, resume, or discard another job's checkpoint.

Discard is allowed only when the relevant Python worker is not starting, running, stopping, or paused. An active discard returns HTTP 409. Repeated discard is idempotent and reports `discarded: false` when no checkpoint remains.

## Security and data handling

- Keep the default local dashboard and API bound to loopback.
- Protected hosting must use the existing dashboard authentication, HTTPS, host restrictions, and same-origin mutation checks.
- Job and checkpoint endpoints reuse the same Flask protection middleware; they do not create a separate weaker access path.
- Saved wordlists are selected by opaque IDs from private backend storage. Do not submit filesystem paths or inline candidate arrays to Python.
- Job snapshots and checkpoint metadata exclude target hashes, candidate contents, and recovered plaintext. Audit History remains the separate record/reporting surface.

Only audit hashes and candidate lists you own or are explicitly authorized to test.

## Backend differences

| Behavior | Python | Rust |
|---|---|---|
| Worker model | One current worker per process | Multiple asynchronous jobs |
| Create input | Saved wordlist ID or bounded charset | Bounded candidate array; saved IDs for hashlist |
| Job detail | Current worker or validated checkpoint snapshot | Live or durable job snapshot |
| Checkpoint resume | Server-owned checkpoint, bound to job ID | Client-held snapshot plus exact ordered candidate list/fingerprint |
| Full run history | Audit History | Audit History plus durable job snapshots |

Do not infer that the shared `/api/v1/jobs` route means identical backend semantics.

## Compatibility

Older Python releases may advertise `read: true` with `read_detail: false` and `create: false`. The frontend retains a narrow compatibility bridge to the older `/api/v1/session*` routes for those releases. The current Python implementation advertises the full lifecycle and the current Astro frontend uses the ID-based Jobs endpoints.

Legacy routes remain available for existing clients:

- `GET /api/v1/session`
- `POST /api/v1/session/start`
- `POST /api/v1/session/hashlist/start`
- `GET /api/v1/session/checkpoint`
- `POST /api/v1/session/checkpoint/discard`

New clients should use the canonical Jobs endpoints above.

## Verification

The implementation is covered by:

- Python backend tests for capability flags, create/list/detail, ID-bound actions, checkpoint inspection/discard, mismatched IDs, and active-state conflicts.
- Adapter tests for Python Jobs API reads, creation, controls, checkpoint inspection/discard, capability handling, and secret-free input handling.
- Astro browser tests for Python Jobs capability reporting and invalid-checkpoint polling recovery.
- Live Flask integration for the full Python create/read/detail/pause/resume/cancel/checkpoint/discard lifecycle and active History-clear guards.
