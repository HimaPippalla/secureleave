"""Authentication abuse cases: ASVS V2/V3, OWASP API2:2023 Broken Authentication."""

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt

from app.config import get_settings
from app.models import Role, User
from tests.conftest import TEST_PW


def _login(client, email, password=TEST_PW):
    return client.post("/auth/login", json={"email": email, "password": password})


def test_register_login_me_flow(client):
    pw = TEST_PW
    r = client.post("/auth/register", json={"email": "new@example.com", "full_name": "New", "password": pw})
    assert r.status_code == 201 and r.json()["role"] == "employee"
    assert "password" not in json.dumps(r.json())
    tokens = _login(client, "new@example.com").json()
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me.status_code == 200 and me.json()["email"] == "new@example.com"


def test_registration_mass_assignment_role_rejected(client):
    r = client.post("/auth/register", json={"email": "evil@example.com", "full_name": "E",
                                            "password": TEST_PW, "role": "hr", "is_active": True})
    assert r.status_code == 422


def test_weak_and_short_passwords_rejected(client):
    for pw in ["short1", "onlyletterslongpassword", "1234567890123456"]:
        r = client.post("/auth/register", json={"email": "w@example.com", "full_name": "W", "password": pw})
        assert r.status_code == 422, pw


def test_login_errors_are_indistinguishable(client, make):
    u = make.user()
    wrong_pw = _login(client, u.email, "definitely-wrong-1")
    no_user = _login(client, "ghost@example.com")
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


def test_sql_injection_payloads_in_login(client, make):
    make.user()
    for payload in ["' OR '1'='1", "admin'--", "x@example.com' OR 1=1--"]:
        r = client.post("/auth/login", json={"email": payload, "password": "' OR '1'='1"})
        assert r.status_code in (401, 422)  # rejected by validation or credentials, never 200/500


def test_account_lockout_after_repeated_failures(client, make):
    u = make.user()
    for _ in range(get_settings().max_failed_logins):
        assert _login(client, u.email, "wrong-password-1").status_code == 401
    # Correct password is now refused too, with the same generic error.
    r = _login(client, u.email)
    assert r.status_code == 401 and r.json() == {"detail": "Invalid credentials"}


def test_login_rate_limit(client):
    codes = [_login(client, f"u{i}@example.com").status_code for i in range(get_settings().login_rate_limit + 2)]
    assert codes[-1] == 429 and 429 not in codes[:5]


def test_inactive_user_cannot_login_or_use_token(client, make):
    u = make.user()
    headers = make.auth(u)
    u.is_active = False
    make.db.commit()
    assert _login(client, u.email).status_code == 401
    assert client.get("/auth/me", headers=headers).status_code == 401


# ---- JWT attacks ----
def _forge(payload, key, alg="HS256"):
    return jwt.encode(payload, key, algorithm=alg)


def _claims(user, **over):
    s = get_settings()
    now = datetime.now(UTC)
    c = {"sub": user.id, "tv": 0, "typ": "access", "jti": "x", "iss": s.jwt_issuer, "aud": s.jwt_audience,
         "iat": now, "exp": now + timedelta(minutes=5)}
    c.update(over)
    return c


def test_jwt_alg_none_rejected(client, make):
    u = make.user()
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    c = _claims(u)
    c["iat"], c["exp"] = int(c["iat"].timestamp()), int(c["exp"].timestamp())
    token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(c)}."
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_jwt_bad_signature_expired_wrong_aud_wrong_type(client, make):
    u = make.user()
    key = get_settings().secret_key
    cases = {
        "bad signature": _forge(_claims(u), "x" * 40),
        "expired": _forge(_claims(u, exp=datetime.now(UTC) - timedelta(minutes=1)), key),
        "wrong audience": _forge(_claims(u, aud="other-api"), key),
        "wrong issuer": _forge(_claims(u, iss="evil"), key),
        "refresh typed": _forge(_claims(u, typ="refresh"), key),
        "stale token_version": _forge(_claims(u, tv=99), key),
    }
    for name, token in cases.items():
        r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401, name
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {_forge(_claims(u), key)}"}).status_code == 200


def test_missing_and_garbage_token(client):
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer not.a.jwt"}).status_code == 401


def test_role_in_token_is_ignored_demotion_is_immediate(client, make):
    hr = make.user(Role.hr)
    h = make.auth(hr)
    assert client.get("/admin/users", headers=h).status_code == 200
    hr.role = Role.employee
    make.db.commit()
    assert client.get("/admin/users", headers=h).status_code == 403  # same token, new role


# ---- refresh tokens ----
def test_refresh_rotation_and_reuse_detection(client, make):
    u = make.user()
    t1 = _login(client, u.email).json()
    t2 = client.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert t2.status_code == 200
    t2 = t2.json()
    assert t2["refresh_token"] != t1["refresh_token"]

    # Replaying the already-rotated token = theft signal -> whole family revoked.
    assert client.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": t2["refresh_token"]}).status_code == 401

    actions = [e["action"] for e in client.get("/admin/audit", headers=make.auth(make.user(Role.hr))).json()]
    assert "auth.refresh_reuse_detected" in actions


def test_refresh_token_unknown_and_malformed(client):
    assert client.post("/auth/refresh", json={"refresh_token": "a" * 64}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": "x"}).status_code == 422


def test_logout_revokes_refresh_token(client, make):
    u = make.user()
    t = _login(client, u.email).json()
    h = {"Authorization": f"Bearer {t['access_token']}"}
    assert client.post("/auth/logout", json={"refresh_token": t["refresh_token"]}, headers=h).status_code == 204
    assert client.post("/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401


def test_logout_cannot_revoke_someone_elses_token(client, make):
    a, b = make.user(), make.user()
    ta = _login(client, a.email).json()
    tb = _login(client, b.email).json()
    hb = {"Authorization": f"Bearer {tb['access_token']}"}
    client.post("/auth/logout", json={"refresh_token": ta["refresh_token"]}, headers=hb)
    assert client.post("/auth/refresh", json={"refresh_token": ta["refresh_token"]}).status_code == 200


def test_change_password_invalidates_sessions(client, make):
    u = make.user()
    t = _login(client, u.email).json()
    h = {"Authorization": f"Bearer {t['access_token']}"}
    new_pw = TEST_PW + "-new"
    assert client.post("/auth/change-password", headers=h,
                       json={"current_password": "wrong-password-1", "new_password": new_pw}).status_code == 403
    assert client.post("/auth/change-password", headers=h,
                       json={"current_password": TEST_PW, "new_password": new_pw}).status_code == 204
    assert client.get("/auth/me", headers=h).status_code == 401  # old access token dead
    assert client.post("/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401
    assert _login(client, u.email, new_pw).status_code == 200


def test_passwords_stored_as_argon2id_and_tokens_hashed(client, make, db):
    u = make.user()
    t = _login(client, u.email).json()
    from app.models import RefreshToken
    assert db.get(User, u.id).password_hash.startswith("$argon2id$")
    assert all(rt.token_hash != t["refresh_token"] for rt in db.query(RefreshToken))
