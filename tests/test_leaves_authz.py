"""Authorization abuse cases: OWASP API1 (BOLA), API3 (property-level), API5 (function-level),
Top 10 A01 Broken Access Control, ASVS V4."""

from app.models import LeaveRequest, LeaveStatus, Role
from tests.conftest import leave_payload


def _create(client, make, user, **over):
    r = client.post("/leaves", json=leave_payload(**over), headers=make.auth(user))
    assert r.status_code == 201, r.text
    return r.json()


def _decide(client, make, user, leave_id, action="approve"):
    return client.post(f"/leaves/{leave_id}/decision", json={"action": action}, headers=make.auth(user))


def org(make):
    hr = make.user(Role.hr)
    mgr = make.user(Role.manager)
    emp = make.user(Role.employee, manager=mgr)
    return hr, mgr, emp


# ---- happy path ----
def test_full_two_stage_approval(client, make):
    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    assert leave["status"] == "PENDING_MANAGER"
    assert _decide(client, make, mgr, leave["id"]).json()["status"] == "PENDING_HR"
    done = _decide(client, make, hr, leave["id"]).json()
    assert done["status"] == "APPROVED" and done["manager_decided_by"] == mgr.id and done["hr_decided_by"] == hr.id


def test_rejection_ends_workflow(client, make):
    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    assert _decide(client, make, mgr, leave["id"], "reject").json()["status"] == "REJECTED"
    assert _decide(client, make, hr, leave["id"]).status_code == 409


# ---- BOLA / IDOR ----
def test_bola_other_employee_cannot_read_leave(client, make):
    _, mgr, alice = org(make)
    bob = make.user(Role.employee, manager=mgr)
    leave = _create(client, make, alice)
    r = client.get(f"/leaves/{leave['id']}", headers=make.auth(bob))
    assert r.status_code == 404  # not 403: existence is not disclosed
    assert client.get(f"/leaves/{leave['id']}", headers=make.auth(alice)).status_code == 200


def test_bola_unrelated_manager_cannot_read_or_decide(client, make):
    _, _, alice = org(make)
    other_mgr = make.user(Role.manager)
    leave = _create(client, make, alice)
    assert client.get(f"/leaves/{leave['id']}", headers=make.auth(other_mgr)).status_code == 404
    assert _decide(client, make, other_mgr, leave["id"]).status_code == 404


def test_bola_cannot_cancel_other_users_leave(client, make):
    _, mgr, alice = org(make)
    bob = make.user(Role.employee, manager=mgr)
    leave = _create(client, make, alice)
    assert client.post(f"/leaves/{leave['id']}/cancel", headers=make.auth(bob)).status_code == 404
    # Her own manager can *see* it but is not the owner -> forbidden, not allowed.
    assert client.post(f"/leaves/{leave['id']}/cancel", headers=make.auth(mgr)).status_code == 403
    assert client.post(f"/leaves/{leave['id']}/cancel", headers=make.auth(alice)).json()["status"] == "CANCELLED"


def test_listing_only_returns_own_leaves(client, make):
    _, mgr, alice = org(make)
    bob = make.user(Role.employee, manager=mgr)
    _create(client, make, alice)
    assert client.get("/leaves/mine", headers=make.auth(bob)).json() == []


def test_review_queue_is_scoped_to_assigned_reports(client, make):
    hr, mgr, alice = org(make)
    other_mgr = make.user(Role.manager)
    carol = make.user(Role.employee, manager=other_mgr)
    la, lc = _create(client, make, alice), _create(client, make, carol)
    ids = [x["id"] for x in client.get("/leaves/review-queue", headers=make.auth(mgr)).json()]
    assert ids == [la["id"]] and lc["id"] not in ids


def test_invalid_uuid_path(client, make):
    assert client.get("/leaves/1", headers=make.auth(make.user())).status_code == 422
    assert client.get("/leaves/1' OR '1'='1", headers=make.auth(make.user())).status_code == 422


# ---- privilege escalation / function-level authz ----
def test_employee_cannot_use_review_or_admin_endpoints(client, make):
    emp = make.user()
    h = make.auth(emp)
    assert client.get("/leaves/review-queue", headers=h).status_code == 403
    assert client.get("/admin/users", headers=h).status_code == 403
    assert client.get("/admin/audit", headers=h).status_code == 403
    assert client.get("/admin/audit/verify", headers=h).status_code == 403
    assert client.patch(f"/admin/users/{emp.id}", json={"role": "hr"}, headers=h).status_code == 403


def test_manager_cannot_escalate_via_admin_api(client, make):
    mgr = make.user(Role.manager)
    assert client.patch(f"/admin/users/{mgr.id}", json={"role": "hr"}, headers=make.auth(mgr)).status_code == 403


def test_hr_cannot_change_own_role_or_deactivate_self(client, make):
    hr = make.user(Role.hr)
    h = make.auth(hr)
    assert client.patch(f"/admin/users/{hr.id}", json={"role": "employee"}, headers=h).status_code == 403
    assert client.patch(f"/admin/users/{hr.id}", json={"is_active": False}, headers=h).status_code == 403


def test_unauthenticated_requests_rejected(client):
    for method, path in [("get", "/leaves/mine"), ("post", "/leaves"), ("get", "/admin/users"),
                         ("get", "/leaves/review-queue")]:
        assert getattr(client, method)(path).status_code == 401


# ---- separation of duties / workflow integrity ----
def test_no_self_approval_even_for_hr_or_manager(client, make):
    hr1, hr2 = make.user(Role.hr), make.user(Role.hr)
    own = _create(client, make, hr1)  # no manager -> goes to HR stage
    assert own["status"] == "PENDING_HR"
    assert _decide(client, make, hr1, own["id"]).status_code == 403
    assert _decide(client, make, hr2, own["id"]).json()["status"] == "APPROVED"

    mgr = make.user(Role.manager)
    mine = _create(client, make, mgr)
    assert _decide(client, make, mgr, mine["id"]).status_code == 403


def test_manager_cannot_skip_to_hr_stage_and_hr_cannot_act_early(client, make):
    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    assert _decide(client, make, hr, leave["id"]).status_code == 403   # HR can't pre-empt manager
    _decide(client, make, mgr, leave["id"])
    assert _decide(client, make, mgr, leave["id"]).status_code == 403  # manager can't do HR stage


def test_same_person_cannot_clear_both_stages(client, make, db):
    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    _decide(client, make, mgr, leave["id"])
    mgr.role = Role.hr  # even if a manager is later promoted to HR mid-flow
    db.commit()
    assert _decide(client, make, mgr, leave["id"]).status_code == 403


def test_double_decision_conflict(client, make):
    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    _decide(client, make, mgr, leave["id"])
    _decide(client, make, hr, leave["id"])
    assert _decide(client, make, hr, leave["id"]).status_code == 409


def test_compare_and_set_blocks_stale_decision(client, make, db, monkeypatch):
    """Race condition: the approver read the row as PENDING_MANAGER, but another request
    changed it before our UPDATE ran. The guarded UPDATE must match 0 rows -> 409."""
    from app.database import SessionLocal

    hr, mgr, emp = org(make)
    leave = _create(client, make, emp)
    with SessionLocal() as other:
        stale = other.get(LeaveRequest, leave["id"])
        _ = stale.owner.manager_id  # eager-load so the stale copy works detached
    row = db.get(LeaveRequest, leave["id"])
    row.status = LeaveStatus.CANCELLED
    db.commit()
    monkeypatch.setattr("app.routers.leaves.get_visible_leave", lambda *a, **k: stale)
    r = _decide(client, make, mgr, leave["id"])
    assert r.status_code == 409 and "concurrently" in r.json()["detail"]
    assert db.get(LeaveRequest, leave["id"]).status == LeaveStatus.CANCELLED


# ---- mass assignment / input validation ----
def test_mass_assignment_on_leave_create(client, make):
    emp = make.user()
    victim = make.user()
    for extra in ({"status": "APPROVED"}, {"user_id": victim.id}, {"hr_decided_by": emp.id}, {"id": "x"}):
        r = client.post("/leaves", json=leave_payload(**extra), headers=make.auth(emp))
        assert r.status_code == 422, extra


def test_leave_always_owned_by_authenticated_user(client, make):
    emp = make.user()
    assert _create(client, make, emp)["user_id"] == emp.id


def test_input_validation_and_business_rules(client, make):
    emp = make.user()
    h = make.auth(emp)
    bad = [
        leave_payload(leave_type="vacation"),
        leave_payload(reason="x"),
        leave_payload(reason="a" * 501),
        leave_payload(reason="bad\x00reason"),
        leave_payload(start_date="2020-01-01", end_date="2020-01-02"),
        leave_payload(length=90),
    ]
    for b in bad:
        assert client.post("/leaves", json=b, headers=h).status_code == 422, b
    p = leave_payload()
    p["end_date"] = "2000-01-01"
    assert client.post("/leaves", json=p, headers=h).status_code == 422


def test_overlapping_leave_conflict(client, make):
    emp = make.user()
    _create(client, make, emp, offset_days=5, length=3)
    r = client.post("/leaves", json=leave_payload(offset_days=6, length=1), headers=make.auth(emp))
    assert r.status_code == 409


def test_stored_xss_payload_is_returned_inert_as_json(client, make):
    emp = make.user()
    leave = _create(client, make, emp, reason="<script>alert(1)</script>")
    r = client.get(f"/leaves/{leave['id']}", headers=make.auth(emp))
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-content-type-options"] == "nosniff"


# ---- admin hierarchy rules ----
def test_admin_manager_assignment_rules(client, make):
    hr = make.user(Role.hr)
    mgr, emp, other = make.user(Role.manager), make.user(), make.user()
    h = make.auth(hr)
    assert client.patch(f"/admin/users/{emp.id}", json={"manager_id": mgr.id}, headers=h).json()["manager_id"] == mgr.id
    assert client.patch(f"/admin/users/{emp.id}", json={"manager_id": other.id}, headers=h).status_code == 422
    assert client.patch(f"/admin/users/{emp.id}", json={"manager_id": emp.id}, headers=h).status_code == 422
    assert client.patch(f"/admin/users/{mgr.id}", json={"role": "employee"}, headers=h).status_code == 409
    assert client.patch(f"/admin/users/{emp.id}", json={"password_hash": "x"}, headers=h).status_code == 422


def test_deactivating_user_kills_sessions(client, make):
    hr, emp = make.user(Role.hr), make.user()
    h = make.auth(emp)
    assert client.get("/auth/me", headers=h).status_code == 200
    client.patch(f"/admin/users/{emp.id}", json={"is_active": False}, headers=make.auth(hr))
    assert client.get("/auth/me", headers=h).status_code == 401
