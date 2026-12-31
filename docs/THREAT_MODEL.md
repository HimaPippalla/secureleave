# Threat Model (STRIDE)

## Assets
Credentials and tokens · leave records (personal/medical reasons) · role & reporting-line data · audit trail integrity · signing keys.

## Actors
Anonymous attacker · malicious authenticated employee · malicious/compromised manager · malicious insider with DB access · compromised dependency or CI.

## Data-flow diagram

```mermaid
flowchart LR
    U[Client / browser] -- "HTTPS (TB1)" --> P[Reverse proxy / TLS]
    P --> A[FastAPI app]
    A -- "SQL via ORM (TB2)" --> D[(Database)]
    A -- "HMAC chain" --> L[(Audit log table)]
    S[[Secrets: files / env]] --> A
    CI[GitHub Actions] -- "build + scan (TB3)" --> R[(Container registry)]
    R --> A
```

Trust boundaries: **TB1** internet ↔ proxy, **TB2** app ↔ database, **TB3** CI ↔ production artefacts.

## STRIDE analysis

| # | Threat | Category | Mitigation in code | Test |
|---|---|---|---|---|
| T1 | Credential stuffing / brute force | S | IP rate limit, lockout, Argon2id, generic errors | `test_login_rate_limit`, `test_account_lockout_*` |
| T2 | User enumeration via errors/timing | I | identical 401 body, dummy-hash verify | `test_login_errors_are_indistinguishable` |
| T3 | Forged / tampered JWT (alg=none, bad sig, wrong aud/iss/type) | S/T | algorithm allow-list, required claims, `typ` check | `test_jwt_*` |
| T4 | Stolen refresh token replay | S | rotation, hashed storage, reuse ⇒ family revoked + audited | `test_refresh_rotation_and_reuse_detection` |
| T5 | Stale privileges after demotion/deactivation | E | roles read from DB; `token_version` bump | `test_role_in_token_is_ignored_*`, `test_deactivating_user_*` |
| T6 | BOLA/IDOR on `/leaves/{id}` | I/E | per-object ownership/assignment check, 404 on miss, UUID ids | `test_bola_*` |
| T7 | Vertical privilege escalation (employee → HR) | E | `require_roles`, admin self-change blocked, no role in registration | `test_employee_cannot_use_*`, `test_registration_mass_assignment_*` |
| T8 | Mass assignment (`status`, `user_id`, `role`) | T/E | `extra="forbid"` schemas | `test_mass_assignment_*` |
| T9 | Self-approval / skipping approval stage / dual-stage approval | T/E | explicit workflow state-machine checks | `test_no_self_approval_*`, `test_manager_cannot_skip_*`, `test_same_person_*` |
| T10 | Race condition (double approval, approve-after-cancel) | T | compare-and-set `UPDATE … WHERE status = expected` | `test_compare_and_set_blocks_stale_decision` |
| T11 | SQL injection | T | SQLAlchemy parameterised queries only; typed/validated inputs | `test_sql_injection_payloads_in_login`, `test_invalid_uuid_path` |
| T12 | Stored XSS via free-text `reason` | T/I | JSON-only responses, nosniff, CSP `default-src 'none'`; control chars rejected (clients must still encode on render) | `test_stored_xss_payload_*` |
| T13 | Audit log tampering / repudiation | R | HMAC hash chain, verify endpoint, denials logged | `test_audit_detects_*` |
| T14 | Secret leakage in logs / repo / image | I | no secrets in audit details, Gitleaks, secrets from env/files, `.dockerignore` | `test_audit_never_contains_secrets`, CI |
| T15 | Resource exhaustion (huge bodies, giant passwords, floods, unbounded lists) | D | body cap, field max lengths, pagination caps, rate limits, pending-request quota | `test_oversized_body_rejected` |
| T16 | Information disclosure via errors / docs | I | generic 500, docs/OpenAPI off in prod | `test_unhandled_errors_do_not_leak_details` |
| T17 | Vulnerable / malicious dependency | T | pip-audit, Snyk, Dependabot, Dependency Review, SBOM | CI |
| T18 | Vulnerable base image / misconfigured container | E | slim image, non-root, read-only FS, Trivy, Checkov | CI |
| T19 | Compromised CI or action supply chain | T | least-privilege `permissions`, Dependabot for actions, SHA pinning recommended | CI config |

## Residual risks
No MFA; single-node rate limiting; audit tail truncation (see README limitations); HS256 symmetric key (rotate periodically, move to asymmetric keys if multiple verifiers are introduced).
