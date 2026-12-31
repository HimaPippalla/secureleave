# SecureLeave: Secure REST API & DevSecOps Pipeline

A leave-approval API built to be attacked and defended in public: **FastAPI + JWT + RBAC**, with
object-level authorization, separation of duties, a tamper-evident audit log, and a GitHub Actions
pipeline that runs **SAST, SCA, secret detection, container/IaC scanning and DAST** on every change.

> Domain: institute leave management (student / faculty-manager / HR). The interesting part is not the
> CRUD. It is how each security control is implemented, **tested with abuse cases**, and mapped to
> OWASP Top 10, OWASP API Top 10 and ASVS.

## Features

| Area | What is implemented | Proven by |
|---|---|---|
| Authentication | Argon2id hashing, JWT access tokens (15 min, `iss`/`aud`/`jti`/`typ`/`exp` enforced, HS256 allow-list), opaque refresh tokens stored hashed, **rotation + reuse detection** (replay revokes the whole token family) | `tests/test_auth.py` |
| Credential attacks | Per-IP rate limiting, account lockout, identical error for unknown user / bad password / locked, dummy-hash timing equalisation, strong-password policy, password change/logout-all invalidates every session (`token_version`) | `test_auth.py` |
| Authorization | RBAC (employee / manager / hr) evaluated **from the DB on every request**, never from token claims; **object-level checks (BOLA/IDOR)** return 404 for foreign objects; UUID identifiers | `tests/test_leaves_authz.py` |
| Business logic | Two-stage approval (manager → HR), **no self-approval**, no stage skipping, one person cannot clear both stages, HR cannot change own role, **compare-and-set updates** against race conditions, overlap and pending-quota checks | `test_leaves_authz.py` |
| Input handling | Pydantic `extra="forbid"` on all inputs (**mass-assignment impossible**), length/date/enum validation, control-character rejection, parameterised ORM queries only, body-size cap | `test_leaves_authz.py`, `test_audit_and_hardening.py` |
| Auditability | HMAC-SHA256 **hash-chained audit log**; edits and deletions are detected by `/admin/audit/verify`; denials and refresh-token reuse are logged; secrets never logged | `test_audit_and_hardening.py` |
| Hardening | Security headers (CSP, HSTS in prod, nosniff, frame deny, no-store), docs disabled in prod, generic 500s, fail-closed config (app refuses to start with weak/identical secrets), file-based secrets support | `test_audit_and_hardening.py` |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env     # then fill SECRET_KEY and AUDIT_HMAC_KEY (command is in the file)
pytest --cov=app         # 51 tests
python -m scripts.seed_demo          # local demo users (random passwords printed once)
uvicorn app.main:app --reload        # http://127.0.0.1:8000/docs
```

First real HR account: `HR_EMAIL=you@college.edu python -m scripts.create_hr`
(there is deliberately no public route to become HR).

Docker: `docker compose up --build` (read-only filesystem, all capabilities dropped, non-root UID 10001).

## API overview

| Method & path | Who | Notes |
|---|---|---|
| `POST /auth/register` | anyone | always creates an `employee`; optional email-domain allow-list |
| `POST /auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/logout-all`, `/auth/change-password`; `GET /auth/me` | see `/docs` | rotation, reuse detection |
| `POST /leaves`, `GET /leaves/mine`, `GET /leaves/{id}`, `POST /leaves/{id}/cancel` | authenticated | owner / assigned manager / HR can view; only owner can cancel |
| `GET /leaves/review-queue`, `POST /leaves/{id}/decision` | manager, hr | manager sees only own reports; HR sees HR-stage items |
| `GET /admin/users`, `PATCH /admin/users/{id}` | hr | role / manager / activation (not for self) |
| `GET /admin/audit`, `GET /admin/audit/verify` | hr | verify returns chain status + head hash |

Workflow: `PENDING_MANAGER → PENDING_HR → APPROVED`, with `REJECTED` / `CANCELLED` as terminal states.
A user with no manager (e.g. a manager's own request) goes straight to the HR stage.

## CI/CD security pipeline (`.github/workflows/`)

| Stage | Tool | Fails the build when |
|---|---|---|
| Tests + lint | pytest (≥ 90 % coverage), Ruff (incl. `flake8-bandit` rules) | any test, lint rule or coverage threshold fails |
| Secret detection | Gitleaks (full git history) | a secret is found |
| SAST | Bandit, Semgrep (OWASP Top 10, Python, JWT, secrets rule packs), CodeQL (`security-extended`) | medium+ finding; results uploaded as SARIF to *Security → Code scanning* |
| SCA | pip-audit (OSV/PyPI), Snyk (if `SNYK_TOKEN` set), Dependency Review on PRs, Dependabot | known vulnerable dependency (high+) |
| Quality gate | SonarCloud (optional, if `SONAR_TOKEN` set) | quality gate fails |
| Container | Trivy (HIGH/CRITICAL, fixable), CycloneDX SBOM | fixable HIGH/CRITICAL CVE in the image |
| IaC / config | Checkov on Dockerfile + Kubernetes manifests | any failed policy |
| DAST | OWASP ZAP API scan driven by the live OpenAPI schema | alerts not allow-listed in `.zap/rules.tsv` |
| Gate | single `Security gate` job | any stage not `success`; make it the **required status check** |

Workflow permissions are least-privilege (`contents: read`); jobs elevate only what they need.

### Repo settings to enable after pushing
1. *Settings → Code security*: enable Dependabot alerts + security updates, secret scanning + push protection, code scanning.
2. *Settings → Branches*: protect `main`, require PRs and the `Security gate` status check.
3. Optional secrets: `SNYK_TOKEN`, `SONAR_TOKEN` (and `GITLEAKS_LICENSE` only for org-owned repos).
4. Pin actions by commit SHA once the pipeline is stable (Dependabot will keep them current).

## Docs
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): data-flow diagram, trust boundaries, STRIDE table
- [`docs/ASVS_MAPPING.md`](docs/ASVS_MAPPING.md): OWASP ASVS 4.0.3 / API Top 10 control mapping with evidence
- [`docs/DEMO.md`](docs/DEMO.md): "break it on purpose" walkthrough showing the pipeline catching real bugs
- [`SECURITY.md`](SECURITY.md): responsible-disclosure policy
- [`deploy/k8s/`](deploy/k8s/secureleave.yaml): hardened Kubernetes reference manifest (PSS *restricted*, default-deny NetworkPolicy, secrets as files)

## Known limitations (deliberate scope boundaries)
- Rate limiter and SQLite are single-instance; use Redis + PostgreSQL to scale out (interfaces are isolated for this).
- Audit-log tail truncation needs the head hash anchored externally (e.g. periodically written to a separate system).
- Refresh tokens live in the DB; there is no MFA/SSO. For institute use, front with OIDC.
- Schema creation uses `create_all`; adopt Alembic migrations for production.
