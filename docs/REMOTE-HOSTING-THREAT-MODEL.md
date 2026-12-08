# Rust Remote Hosting Threat Model

**Review date:** 2026-12-08  
**Baseline:** `fe7dfc38f847c8d473470a4ce1cd95551ede9130`  
**Current deployment decision:** **NOT READY — loopback-only**

## 1. System purpose and security objectives

The Rust service is an experimental local API for authorized offline hash auditing. It accepts hash-format, candidate-search, mutation, history, wordlist, and asynchronous-job requests.

Security objectives:

1. Keep the service reachable only from the local machine until a remote architecture is approved.
2. Prevent unauthorized access to audit jobs, results, history, and wordlists.
3. Keep passwords, candidate lists, bearer tokens, encryption passphrases, and recovered values out of logs and persistent job checkpoints.
4. Bound CPU, memory, disk, and request-body consumption.
5. Preserve integrity of audit history and job state.
6. Fail closed when authentication, input validation, or deployment assumptions are not satisfied.

## 2. Assets

| Asset | Why it matters | Required protection |
|---|---|---|
| Submitted target hashes | May be sensitive credential material | Access control, minimization, private logs |
| Candidate lists / wordlists | May contain personal or confidential strings | Do not expose or persist unintentionally; bounded storage |
| Recovered candidate values | Equivalent to plaintext credentials | Strict authorization, no default persistence, redacted logs |
| Audit history and notes | Can reveal targets, paths, and assessment activity | Local file permissions, access control, safe export |
| Encryption passphrase and derived keys | Protect encrypted retained plaintext | Never log or persist passphrases/keys |
| API bearer token | Grants access to every route when configured | Secret manager, rotation, revocation, never log |
| Job IDs, checkpoints, and state | Can reveal progress and permit control/resumption | Authorization on every operation; integrity validation |
| Wordlist files and metadata | Can consume disk and expose local data | Safe paths, quotas, restrictive permissions |
| Service availability | Searches are CPU intensive | Candidate bounds, quotas, concurrency controls |

## 3. Trust boundaries and data flows

### Current local-only topology

```text
Local operator / local browser or CLI
             |
             | loopback HTTP
             v
     Rust Axum API :5001
       |     |      |
       |     |      +--> SQLite audit/job records
       |     +---------> bounded in-memory active job store
       +---------------> hash verification / candidate search
```

The service defaults to `127.0.0.1:5001` and the CLI rejects non-loopback bind addresses. The API middleware checks local Host values and same-origin browser mutations. Optional bearer-token authentication is controlled by `HASHCRYPT_API_TOKEN`; it is not mandatory in the default local-development mode.

### Proposed remote topology

No remote topology is approved. A future design would introduce additional trust boundaries:

- Internet client to TLS edge.
- TLS edge to application service.
- Authentication provider to application identity/authorization layer.
- Application service to persistent storage and job execution.
- Operator access to secrets, logs, backups, and deployment controls.

Do not deploy this proposed topology until the security gates in `RUST-REMOTE-HOSTING-SECURITY.md` are complete.

## 4. Threat actors and misuse cases

- A local untrusted website attempting cross-origin requests or DNS rebinding against a developer's local API.
- A remote attacker probing an accidentally exposed port or tunnel.
- An authenticated user attempting to read or control another user's jobs or audit records.
- A malicious or malformed client submitting oversized inputs, pathological parameters, or excessive concurrent jobs.
- A compromised browser, terminal, proxy, or host attempting to steal bearer tokens or recovered values.
- A malicious dependency or compromised build pipeline introducing code or artifacts.
- An operator misconfiguring network binding, TLS termination, proxy headers, or secrets.

## 5. Threat analysis

| Threat | Current controls | Residual risk / required action |
|---|---|---|
| Accidental public network exposure | Non-loopback bind addresses are rejected by the CLI | Keep this hard gate; test packaging, container, and service-manager paths |
| DNS rebinding / hostile Host | Loopback Host validation in API middleware | Add malformed/missing authority and IPv4/IPv6 edge-case tests |
| Cross-origin state changes | Origin comparison for mutating methods when Origin is present | Specify and test missing-Origin behavior; do not rely on this as the only remote CSRF defense |
| Unauthorized API use | Optional static bearer token; minimum 32 bytes; constant-time comparison | Token is optional locally and has no identity, expiry, rotation, revocation, or scope |
| Unauthorized job access | API authentication middleware applies to routes | No multi-user ownership model; unsuitable for shared remote users |
| Job result disclosure | Job checkpoints omit recovered candidate plaintext | Live job status can return a recovered candidate; strict per-user authorization is required remotely |
| Resource exhaustion | Request-body cap, candidate limits, adaptive limits, retained-job bounds | No verified per-client rate limiting or aggregate remote fairness policy |
| Storage exhaustion / unsafe file access | Wordlist validation, bounded file sizes/counts, safe storage helpers | Recheck disk quotas, permissions, symlink/race handling, backup and retention under remote deployment |
| Secret leakage | Checkpoints omit candidate plaintext; optional encrypted audit storage exists | Review every log/error path and deployment telemetry; never log tokens/passphrases/results |
| Transport interception | Local loopback deployment | No TLS in the Rust listener; remote deployment requires TLS and a reviewed proxy model |
| Proxy trust confusion | No trusted-proxy model established | Do not trust X-Forwarded-* headers or deploy behind a proxy until exact trust rules exist |
| Dependency compromise | Cargo lockfile and CI build/test process | Add automated advisory scanning, policy, triage, and artifact provenance review |
| Unsafe shutdown / interrupted jobs | Persisted checkpoints and interrupted-state model | Validate shutdown hooks, restart boundaries, and duplicate execution under failure |

## 6. Security assumptions

The current design assumes:

- The operator controls the local machine.
- The API is accessed only through loopback.
- The operator protects the host account and any configured API token.
- Candidate lists are supplied for authorized offline assessments.
- The SQLite database and wordlist directory are local application data.
- The service is not a multi-tenant application.

If any assumption changes, the current security decision must be revisited before deployment.

## 7. Security invariants

The following must remain true:

1. Non-loopback binds are rejected until a separately reviewed remote mode is approved.
2. A bearer token does not override the loopback-only rule.
3. No candidate plaintext is stored in job checkpoints.
4. Recovered plaintext is not retained unless the user explicitly opts into encrypted audit storage.
5. Every job read and control operation passes through the same authentication middleware.
6. Input sizes, candidate counts, and adaptive work factors remain bounded.
7. No wildcard CORS or arbitrary forwarded-header trust is introduced.
8. Authentication and origin checks are never disabled to make frontend integration pass.
9. Errors and logs never contain passwords, tokens, encryption keys, or recovered sensitive values.
10. Remote readiness is not inferred from a successful local build or test run.

## 8. Required validation plan

Before remote hosting can be reconsidered, add and pass tests for:

- Non-loopback IPv4, IPv6, wildcard, and hostname bind rejection.
- Host header parsing with ports, bracketed IPv6, missing values, malformed values, and unexpected authority forms.
- Same-origin, cross-origin, null-Origin, and missing-Origin state-changing requests.
- Missing, invalid, short, rotated, expired, and revoked credentials.
- Authorization boundaries across job list, detail, checkpoint, pause, resume, cancel, history, exports, and wordlist operations.
- Request-size, candidate-count, candidate-byte, upload, disk, queue, and concurrency limits.
- Rate-limit behavior and recovery after throttling.
- Secret redaction in logs, error responses, telemetry, and crash output.
- TLS certificate failure, proxy trust, forwarded-header spoofing, and HTTPS downgrade attempts.
- Graceful shutdown, abrupt termination, checkpoint recovery, and duplicate job submission.
- Dependency vulnerability policy and reproducible release artifact verification.

## 9. Decision

**Remote hosting: NOT READY.**

The current loopback-only service may continue to be used in a controlled local environment. A future remote-hosting implementation requires a new architecture decision, explicit user-facing configuration, security tests, independent review, and successful CI on the exact candidate commit. The loopback restriction must not be relaxed as a shortcut.
