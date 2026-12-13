# Checkpoint Semantics and Backend Parity

**Status: audit complete; implementation parity remains open.**

This document records the current Python and Rust checkpoint contracts so backend selection is not enabled on the assumption that the two formats are already portable.

## Python dashboard checkpoint

- Storage: `dashboard_checkpoint.json` under `storage._default_data_dir()`.
- Envelope: `schema_version: 1` plus a JSON object payload, handled by `hashcrypt/checkpoint.py`.
- Atomicity: write to a temporary file in the destination directory, flush and fsync, then replace the destination. On POSIX, the temporary file is mode 0600.
- Load safety: maximum 1 MiB, UTF-8 JSON, exact schema version, and object payload required.
- Payload: search configuration, phase, algorithm/candidate offsets, and wordlist signature. Hashlist mode additionally records target/match metadata and candidate offsets.
- Validation: the dashboard revalidates configuration, trusted file locations, input signatures, algorithm compatibility, candidate bounds, and recorded matches before exposing or resuming a checkpoint.
- Lifecycle: progress is periodically persisted; checkpoint inspection returns safe metadata; resume validates again; discard is rejected while a session is active.
- Candidate source: trusted input files are reopened and validated. Recovered plaintext is not stored as a checkpoint value.

## Rust async-job checkpoint

- Storage: JSON serialized in SQLite `async_jobs.checkpoint_json`.
- Envelope: `JobCheckpoint` version 1, containing algorithm/target/salt metadata, progress, candidate count, attempts, and a fingerprint of the exact ordered candidate list. Hashlist target and partial-match metadata are embedded in the target field.
- Persistence: snapshots are written periodically (after batches of attempts) and on pause/terminal transitions. A persisted active-state row from a previous server process is exposed as interrupted and can be recovered.
- Resume: the caller must supply the original ordered candidate list; the fingerprint and progress metadata are checked before a new job is created. Hashlist match metadata is reverified against the supplied candidates.
- Privacy: recovered candidate plaintext is stripped from the durable checkpoint before it is written to SQLite.
- Lifecycle: job checkpoint inspection and resume are exposed through the versioned jobs API. The checkpoint belongs to a job record; it is not the Python dashboard's single global checkpoint file.

## Compatibility decision

The two version-1 records are **not the same schema** and are not cross-backend portable:

| Concern | Python dashboard | Rust async jobs |
|---|---|---|
| Scope | One resumable dashboard session | One persisted async job |
| Candidate source | Trusted saved wordlist / generated keyspace | Caller resupplies exact ordered candidates |
| Integrity binding | File signature and backend validation | SHA-256 fingerprint of ordered candidates |
| Persistence | Atomic JSON file | SQLite job snapshot |
| Hashlist progress | Target/match offsets in dashboard payload | Embedded target/match metadata in job checkpoint |
| Discard | Idle-only checkpoint-file removal | No equivalent global dashboard-checkpoint operation; job history remains separately persisted |

Do not reinterpret one backend's checkpoint as the other's. Do not delete, rewrite, or migrate existing checkpoint data as part of backend selection without an explicit migration contract and recovery tests.

## Required implementation gates

1. Define a shared lifecycle/capability contract while retaining backend-specific checkpoint payloads behind explicit adapters.
2. Decide and document whether resume is same-backend only or cross-backend. Cross-backend resume requires a canonical candidate-source representation, not merely translating offsets.
3. Align inspect, pause, resume, cancel, and discard semantics, including active-job conflicts and idempotent behavior.
4. Specify durability guarantees and crash windows; test restart recovery and interrupted snapshots for both engines.
5. Test missing/changed wordlists, reordered candidate vectors, malformed/tampered metadata, partial hashlist matches, and legacy checkpoint compatibility.
6. Keep backend selection hidden until these gates and the remaining operational-workflow parity tests pass.

**Security constraint:** neither backend may persist recovered plaintext in a checkpoint. Rust remote hosting remains NOT READY and loopback-only; this document does not authorize remote exposure.


## Restart lifecycle consistency increment

The versioned and legacy Rust job-list APIs now apply the same persisted-state normalization: a stored `queued`, `running`, or `paused` job without a live in-process worker is reported as `interrupted`. This avoids presenting a job paused before a server restart as if it were still controllable by the new process. The saved checkpoint remains available for explicit same-backend resume with the exact original ordered candidate list. Terminal states remain unchanged. A focused Rust unit test covers all process-local and terminal states.

This is a lifecycle consistency fix, not a cross-backend checkpoint migration. Python and Rust checkpoint payloads remain backend-specific, and backend selection stays disabled until the remaining parity gates are implemented and tested.

## Python checkpoint lifecycle serialization increment

Checkpoint resume and both legacy/versioned discard endpoints now share a lifecycle lock. Resume holds it from reading and validating the saved checkpoint through registering the replacement job, while discard holds it through the idle-state check and file removal. This closes the race where a resume request could retain an in-memory copy of a checkpoint after a concurrent discard had already reported success. The existing job lock still serializes checkpoint writes with pause/terminal transitions. A regression assertion verifies the resume launcher is called while the lifecycle lock remains held.

This is same-backend lifecycle hardening only. It does not make Python and Rust checkpoint payloads interchangeable, and it does not authorize remote Rust hosting.


## Rust durable snapshot ordering increment

Durable async-job snapshot writes are serialized through a process-wide persistence mutex. After acquiring it, the writer re-reads the latest process-local `JobRecord` before serializing and saving the SQLite row. This prevents a delayed snapshot captured before a newer pause/progress/terminal transition from overwriting that newer state when asynchronous database writes complete out of order.

A regression test supplies an intentionally stale running snapshot while the authoritative in-memory record is paused at a later candidate offset. The persisted state must remain paused with the newer offset and attempt count. The test also asserts that none of the candidate values appear in the serialized checkpoint. CI run [48442590525](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48442590525) passed all 11 jobs on Windows and Linux Rust runners and Python 3.9–3.13.

This ordering guarantee applies to Rust job snapshots within one live server process. It does not make the Rust SQLite record portable to the Python JSON checkpoint file, and it does not change the same-backend-only resume rule.


## Canonical cancellation versus interruption

The normalized API reserves `cancelled` for an explicit stop/cancel action and `interrupted` for a persisted Rust job whose process-local worker was lost during server restart. Python's internal `aborted` worker state is translated to `cancelled` in both the normalized jobs response and the Python session response. The intermediate Python `cancelling` state remains visible while stop is in progress.

Checkpoint availability is independent of the Python session status: after a session becomes cancelled and inactive, its validated checkpoint remains eligible for explicit resume or discard. No cancellation path silently removes checkpoint data. Regression coverage verifies the API mapping, adapter validation, and Astro recovery controls. CI [48443518338](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48443518338) passed 11/11 jobs; portable verification [48443518391](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48443518391) passed Windows/Linux builds and clean-runner checks.


## Rust versioned checkpoint-read envelope

The versioned Rust job-checkpoint read route now wraps the payload with `api_version: 1` and `backend: "rust"`. The legacy non-versioned route remains unchanged. The frontend adapter validates both envelope fields before validating the inner checkpoint schema, preventing a valid-looking checkpoint payload from an unsupported API version or the wrong backend from being accepted.

The Rust route tests, adapter tests, and desktop/mobile browser fixtures exercise this contract. CI run [48444556808](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556808) passed 11/11 jobs; portable verification [48444556922](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556922) passed Windows/Linux build and clean-runner checks; CodeQL [48444556866](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48444556866) passed all four analysis jobs.


## Rust versioned checkpoint-resume response

The Rust `POST /api/v1/jobs/resume` response is versioned with `api_version: 1` and `backend: "rust"`; job fields remain flattened for the current client contract. The legacy non-versioned resume route remains unchanged. The frontend adapter validates the version and selected backend before accepting the new job ID/status. Resume still requires the same Rust backend and the exact original ordered candidate list; this is not cross-backend checkpoint portability.

CI [48446674651](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674651) passed 11/11 jobs. Portable verification [48446674595](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674595) passed Windows/Linux builds and clean-runner checks (4/4).


## Rust versioned checkpoint-resume envelope

The versioned Rust `POST /api/v1/jobs/resume` route now returns the newly created job fields with `api_version: 1` and `backend: "rust"`. The legacy `/api/jobs/resume` alias is unchanged. The frontend adapter validates the version and requires the response backend to match the backend that advertised checkpoint-resume capability before normalizing the new job.

Regression coverage checks both successful same-backend resume and rejection of wrong-version/wrong-backend response envelopes. CI [48446674651](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674651) passed 11/11 jobs; portable verification [48446674595](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446674595) passed Windows/Linux build and clean-runner checks; CodeQL [48446675296](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/48446675296) passed all four analysis jobs.


## Paused Rust checkpoint read as a durability barrier — 2026-12-13

The Rust worker records `in_flight = true` while a candidate is being verified outside the job-store lock. When a job is paused, the checkpoint endpoint waits until that candidate's result has been committed to the in-memory job record and `in_flight` becomes false. It then persists the authoritative record through the serialized snapshot path and reads the committed SQLite row for the response. A caller can therefore use a successful paused checkpoint response as the restart boundary: stopping the server immediately afterward will not lose the candidate result that completed before the response.

The live process-restart test no longer uses a fixed sleep to guess when persistence has settled. It reads the checkpoint, terminates the first Axum process, starts a second process using the same data directory, compares the persisted checkpoint with the returned snapshot, and resumes only after validation. The test also retains negative resume checks for changed/missing candidate lists, invalid progress/match metadata, duplicate targets, and unsupported checkpoint versions.

CI [49072686951](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49072686951) passed all 12 jobs; portable verification [49072686975](https://github.com/abdelrhman-elmsawy/HashCrypt/actions/runs/49072686975) passed Windows/Linux builds and both clean-runner checks. This is a Rust same-backend durability guarantee only. It does not make Rust SQLite checkpoints compatible with Python JSON checkpoints or authorize remote Rust hosting.
