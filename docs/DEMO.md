# Break it on purpose: pipeline demo

Use short-lived branches so `main` stays green. Open a PR for each one, screenshot the failing
check and the *Security → Code scanning* alert for your portfolio, then close the PR without merging.

| Branch | Change | Expected catch |
|---|---|---|
| `demo/sqli` | In `leaves.py`, build a query with an f-string, e.g. `db.execute(text(f"SELECT * FROM leave_requests WHERE reason LIKE '%{q}%'"))` | Semgrep / CodeQL / Bandit flag SQL injection |
| `demo/idor` | Make `get_visible_leave` return `db.get(...)` without the `_can_view` check | **pytest** `test_bola_*` fails |
| `demo/vuln-dep` | Pin an old `pyjwt` (e.g. `2.3.0`) in `requirements.txt` | pip-audit / Snyk / Dependency Review fail |
| `demo/secret` | Commit a fake but patterned key such as `AKIAIOSFODNN7EXAMPLE` | Gitleaks fails (push protection may block it first) |
| `demo/root-container` | Remove `USER 10001` from the Dockerfile | Checkov fails (`CKV_DOCKER_3`) |
| `demo/old-base` | Change the base image to an old tag such as `python:3.8-slim` | Trivy reports HIGH/CRITICAL CVEs |
| `demo/weak-jwt` | Allow `algorithms=["HS256","none"]` | Semgrep JWT rules + `test_jwt_alg_none_rejected` fail |

Once you have run them, add a before/after table of findings per stage to the README, using real
numbers from your own Actions runs.
