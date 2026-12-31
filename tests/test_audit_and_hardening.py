from sqlalchemy import text

from app.models import AuditLog, Role
from tests.conftest import TEST_PW, leave_payload


def test_audit_chain_valid_after_activity(client, make):
    hr, emp = make.user(Role.hr), make.user()
    client.post("/auth/login", json={"email": emp.email, "password": TEST_PW})
    client.post("/auth/login", json={"email": emp.email, "password": "wrong-password-1"})
    client.post("/leaves", json=leave_payload(), headers=make.auth(emp))
    r = client.get("/admin/audit/verify", headers=make.auth(hr)).json()
    assert r["valid"] is True and r["entries"] >= 3 and len(r["head_hash"]) == 64


def test_audit_detects_modified_row(client, make, db):
    hr, emp = make.user(Role.hr), make.user()
    for _ in range(3):
        client.post("/auth/login", json={"email": emp.email, "password": "wrong-password-1"})
    db.execute(text("UPDATE audit_logs SET outcome='success' WHERE id=2"))
    db.commit()
    r = client.get("/admin/audit/verify", headers=make.auth(hr)).json()
    assert r["valid"] is False and r["first_invalid_id"] == 2


def test_audit_detects_deleted_row(client, make, db):
    hr, emp = make.user(Role.hr), make.user()
    for _ in range(4):
        client.post("/auth/login", json={"email": emp.email, "password": "wrong-password-1"})
    db.execute(text("DELETE FROM audit_logs WHERE id=2"))
    db.commit()
    assert client.get("/admin/audit/verify", headers=make.auth(hr)).json()["valid"] is False


def test_audit_never_contains_secrets(client, make, db):
    emp = make.user()
    t = client.post("/auth/login", json={"email": emp.email, "password": TEST_PW}).json()
    blob = " ".join(f"{r.details}{r.resource}" for r in db.query(AuditLog))
    assert TEST_PW not in blob and t["refresh_token"] not in blob and t["access_token"] not in blob


def test_denied_actions_are_audited(client, make, db):
    emp = make.user()
    client.get("/admin/users", headers=make.auth(emp))
    assert db.query(AuditLog).filter_by(action="authz.denied", actor_id=emp.id).count() == 1


def test_security_headers(client):
    r = client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_oversized_body_rejected(client):
    r = client.post("/auth/login", content=b"x" * 70_000, headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_unhandled_errors_do_not_leak_details(make):
    from fastapi.testclient import TestClient

    from app.main import app

    @app.get("/__boom")
    def boom():
        raise RuntimeError("secret internal detail /etc/passwd")

    r = TestClient(app, raise_server_exceptions=False).get("/__boom")
    assert r.status_code == 500 and r.json() == {"detail": "Internal server error"}
    app.router.routes.pop()


def test_app_refuses_weak_or_identical_secrets():
    import pytest
    from pydantic import ValidationError

    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(secret_key="short", audit_hmac_key="y" * 40)
    with pytest.raises(ValidationError):
        Settings(secret_key="z" * 40, audit_hmac_key="z" * 40)
