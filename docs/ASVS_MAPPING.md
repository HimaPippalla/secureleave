# OWASP ASVS 4.0.3 & API Security Top 10 (2023) mapping

| ASVS | Requirement (short) | Implementation | Evidence |
|---|---|---|---|
| V2.1.1 / 2.1.2 | Password ≥ 12 chars, max ≥ 64 | schema min 12 / max 128 | `test_weak_and_short_passwords_rejected` |
| V2.1.7 | Check passwords against context | password must not contain email name | `schemas.RegisterIn` |
| V2.2.1 | Anti-automation / brute-force | rate limit + lockout | `test_login_rate_limit`, `test_account_lockout_*` |
| V2.4.1 | Salted, adaptive password storage | Argon2id | `test_passwords_stored_as_argon2id_*` |
| V2.5.x | Credential change is safe | re-auth on change, session invalidation | `test_change_password_invalidates_sessions` |
| V3.3.1 / 3.3.2 | Logout invalidates session; limited lifetime | revocable refresh tokens, 15-min access tokens | `test_logout_revokes_refresh_token` |
| V3.5.x | Token-based session management | signed JWT, algorithm pinning, claim validation | `test_jwt_*` |
| V4.1.1 / 4.1.3 | Access control enforced server-side, least privilege | `require_roles`, DB-evaluated roles | `test_employee_cannot_use_*` |
| V4.1.5 | Fail securely | deny-by-default dependencies | all authz tests |
| V4.2.1 | Protect against IDOR | object-level checks + 404 | `test_bola_*` |
| V4.2.2 | Anti-CSRF / SoD for sensitive functions | bearer tokens (no cookies); two-stage approval | `test_no_self_approval_*` |
| V5.1.x | Input validation, allow-lists | strict Pydantic models | `test_input_validation_*` |
| V5.1.2 | Mass-assignment protection | `extra="forbid"` | `test_mass_assignment_*` |
| V5.3.4 | Parameterised queries | SQLAlchemy ORM | `test_sql_injection_*`, Semgrep/CodeQL |
| V7.1.x / 7.2.x | No sensitive data in logs; log security events | audit log content rules | `test_audit_never_contains_secrets` |
| V7.3.x | Log protection / integrity | HMAC hash chain | `test_audit_detects_*` |
| V8.3.x | Sensitive data protection | hashed refresh tokens, no-store | `test_passwords_stored_*` |
| V9.1.x | Communications security | HSTS in production (TLS terminated at proxy) | `main.py` |
| V10.3 / V14.2 | Dependency & component integrity | pip-audit, Snyk, Dependabot, SBOM | CI |
| V13.1.x | API security | schema-validated REST, size/rate limits, JSON only | tests + ZAP API scan |
| V14.1 / V14.3 | Build & deploy hardening, no debug info | multi-stage non-root image, generic errors, docs off in prod | Trivy, Checkov |

| OWASP API Top 10 (2023) | Covered by |
|---|---|
| API1 BOLA | `get_visible_leave`, `test_bola_*` |
| API2 Broken Authentication | Argon2id, lockout, JWT validation, refresh rotation |
| API3 Broken Object Property Level Authorization | `extra="forbid"`, explicit response models |
| API4 Unrestricted Resource Consumption | rate limits, body/field/pagination caps |
| API5 Broken Function Level Authorization | `require_roles`, admin self-change block |
| API6 Unrestricted Access to Sensitive Business Flows | approval state machine, overlap + quota checks |
| API7 SSRF | not applicable: the API makes no outbound requests |
| API8 Security Misconfiguration | headers, prod docs off, Checkov/Trivy, fail-closed config |
| API9 Improper Inventory Management | single versioned OpenAPI schema, docs disabled in prod |
| API10 Unsafe Consumption of APIs | not applicable (no third-party API consumption) |
