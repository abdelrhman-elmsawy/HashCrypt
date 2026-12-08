# Rust Remote Hosting Security Review

**Review date:** 2026-12-08  
**Reviewed branch:** `main`  
**Reviewed baseline commit:** `fe7dfc38f847c8d473470a4ce1cd95551ede9130`  
**Decision:** **NOT READY — remote hosting must remain disabled**

## Executive decision

The Rust Axum API is intentionally loopback-only. The CLI rejects any bind address whose IP is not loopback, and the default bind is `127.0.0.1:5001`. The API has additional Host/Origin checks and optional bearer-token authentication. These controls are useful for a local service, but they do not constitute a reviewed remote deployment design.

Do not expose the Rust API through a public interface, reverse proxy, tunnel, container port mapping, or network bind. Do not change the loopback restriction as part of routine feature work.

## Review scope and evidence

This review inspected the current `main` versions of:

- `rust/src/main.rs` — API bind validation and startup.
- `rust/src/server.rs` — Axum routes, request middleware, Host/Origin checks, token validation, body limit, and job API.
- `rust/Cargo.toml` — service dependencies.
- `rust/README.md` — documented local API behavior and constraints.
- `docs/REFERENCE-PARITY.md` and `docs/LAUNCH-READINESS-ROADMAP.md` — known architecture and release limitations.

This is a source-level review of the inspected paths, not a penetration test, independent cryptographic audit, complete dependency audit, or deployment validation. Items not demonstrated by the inspected code are explicitly left unverified.

## Verified controls

| Area | Evidence in current implementation | Assessment |
|---|---|---|
| Network binding | CLI defaults to `127.0.0.1:5001` and rejects non-loopback IPs before binding | Enforced local-only gate |
| Host validation | Middleware accepts loopback hostnames/addresses and rejects other Host values when present | Useful local DNS-rebinding defense; edge cases still require tests |
| Origin validation | State-changing methods compare a supplied Origin to `http://<host>` | Partial CSRF defense; missing-Origin behavior requires explicit regression coverage |
| API authentication | Optional `HASHCRYPT_API_TOKEN`; startup rejects configured tokens shorter than 32 bytes; bearer token is compared using a constant-time helper | Useful additional local safeguard; token is optional in local mode |
| Request size | Axum router applies a 72 MiB default body limit | Bounded, but not a remote DoS strategy |
| Candidate and job bounds | Job API has candidate count/size limits and a retained-job cap documented in the Rust guide | Reduces individual request cost; aggregate CPU/memory policy still needs review |
| Sensitive job persistence | Checkpoint snapshots omit recovered candidate plaintext | Positive data-minimization control |
| Forwarded headers | No trusted-proxy configuration is established in the inspected Rust startup path | No proxy trust model; do not deploy behind a proxy |
| TLS | Rust service starts an HTTP listener; no TLS termination is implemented in this crate | Must be provided and independently validated before any remote design |
| Rate limiting | No per-client or per-token rate limiter was identified in the inspected Axum router | Missing remote abuse control |
| CORS | No permissive CORS layer was identified in the inspected router | Keep this property; do not add wildcard CORS |
| Token lifecycle | A static environment token is accepted; rotation, revocation, per-user identity, and scoped credentials are not implemented | Insufficient for remote multi-user operation |

## Findings

### High

1. **No remote transport or deployment trust model — remote hosting blocked.**  
   The Rust service has no in-process TLS configuration and no documented trusted reverse-proxy contract. A reverse proxy must not be assumed safe merely because it can forward traffic to a loopback listener. There is no verified end-to-end design for client identity, TLS termination, forwarded scheme/host handling, proxy-to-service trust, or secure deployment defaults.

2. **No remote identity, authorization, or token lifecycle — remote hosting blocked.**  
   The optional bearer token is a single static secret. The inspected design does not provide user identities, roles, per-user authorization, revocation, rotation workflow, scoped tokens, or tenant isolation. A shared token is not an adequate remote access-control model.

3. **No request-rate or aggregate resource governance — remote hosting blocked.**  
   Request/body and candidate limits exist, but no per-client rate limiter or remote concurrency/fair-use policy was identified in the router. Candidate work is computationally expensive. Per-request bounds alone do not prevent repeated requests from exhausting CPU or memory.

### Medium

1. **Origin validation permits requests when the Origin header is absent.**  
   The current helper applies its same-origin comparison to state-changing requests when an Origin value is supplied. This is compatible with non-browser clients, but the missing-Origin path needs explicit threat analysis and regression tests before a remote deployment. Do not change this behavior without preserving legitimate CLI/API use and adding a deliberate policy.

2. **Host validation requires broader edge-case tests.**  
   The current helper checks loopback hostnames/addresses when a Host value is present. Add tests for missing Host/authority, IPv4 with ports, bracketed IPv6 with ports, malformed values, case normalization, and unexpected authority forms. The CLI bind restriction remains the primary remote-hosting gate.

3. **Job endpoints return sensitive live results.**  
   A live job status may include a recovered candidate. Access to job identifiers and status endpoints therefore exposes sensitive audit output. A remote design must enforce ownership/authorization on every read and control operation, not merely authenticate the initial job creation.

4. **No remote operational hardening has been verified.**  
   Shutdown behavior, proxy timeout policy, connection limits, request timeouts, audit-log redaction under production load, and deployment secret delivery require a dedicated operational review.

### Low / Informational

1. **The service is explicitly experimental and local-first.**  
   The Rust crate is not a feature-complete replacement for the Python application. Remote deployment would increase the operational and security scope beyond the documented product state.

2. **The current 72 MiB request cap is generous for many API calls.**  
   Review route-specific limits before remote deployment. Keep any reductions compatible with documented candidate and wordlist workflows.

## Required gates before any remote-hosting implementation

All gates below are mandatory. Until every gate is implemented, tested, independently reviewed, and documented, the status remains **NOT READY**.

- [ ] Define a supported deployment topology and explicit trust boundaries.
- [ ] Require TLS for all client connections; document certificate issuance, renewal, and failure behavior.
- [ ] Define a trusted reverse-proxy model, including exact trusted proxy identities and strict forwarded-header handling. Never trust arbitrary forwarded headers.
- [ ] Implement remote authentication with identity, authorization, token expiry, rotation, revocation, and secret-management procedures.
- [ ] Enforce job ownership on list, detail, checkpoint, pause, resume, cancel, and result access.
- [ ] Define CSRF/origin policy for browser clients, including missing-Origin requests and secure cookies where applicable.
- [ ] Define CORS explicitly; do not use wildcard origins with credentials.
- [ ] Add per-identity and per-IP rate limits, concurrency quotas, queue limits, and bounded execution time.
- [ ] Set route-specific request-size limits and upload quotas.
- [ ] Review Host validation, proxy behavior, URL construction, and DNS-rebinding protections.
- [ ] Establish structured security logging with secret, token, password, and recovered-value redaction.
- [ ] Define safe shutdown and job interruption/recovery behavior.
- [ ] Run dependency vulnerability scanning and resolve or document actionable findings.
- [ ] Add adversarial integration tests for every remote security boundary.
- [ ] Complete an independent security review and deployment acceptance checklist.
- [ ] Require all relevant CI workflows to pass on the exact candidate commit.

## Operational rules until approval

- Keep the Rust API bound to loopback only.
- Keep the non-loopback bind rejection in `rust/src/main.rs`.
- Do not expose port 5001 publicly or through a tunnel.
- Do not treat `HASHCRYPT_API_TOKEN` as authorization to expose the service.
- Do not add a wildcard CORS policy or trust forwarded headers.
- Do not mark remote hosting ready because the process starts or local tests pass.

**Final status: NOT READY.** The current local-only guard is a security boundary and must remain in place.
