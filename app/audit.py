"""Tamper-evident audit trail.

entry_hash = HMAC-SHA256(key, prev_hash | canonical_json(entry))

Each record commits to the previous one, so modifying or deleting any historical
row invalidates every hash after it. Because the HMAC key lives outside the
database, someone with DB-write access alone cannot recompute a valid chain.
Limitation: truncating the *tail* is only detectable if the head hash is anchored
externally (see /admin/audit/verify, which returns the head hash).
"""

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .models import AuditLog

GENESIS = "0" * 64


def _digest(prev_hash: str, payload: dict[str, Any]) -> str:
    key = get_settings().audit_hmac_key.encode()
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(key, f"{prev_hash}|{canonical}".encode(), hashlib.sha256).hexdigest()


def _payload(row_or_fields: Any) -> dict[str, Any]:
    g = row_or_fields.get if isinstance(row_or_fields, dict) else lambda k: getattr(row_or_fields, k)
    return {k: g(k) for k in ("ts", "actor_id", "action", "resource", "outcome", "details", "ip")}


def record(
    db: Session,
    *,
    action: str,
    actor_id: str | None = None,
    resource: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    ip: str | None = None,
) -> AuditLog:
    """Append an entry inside the caller's transaction. Never pass secrets in `details`."""
    last = db.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1).with_for_update()
    ).scalar_one_or_none()
    prev = last.entry_hash if last else GENESIS
    fields = {
        "ts": datetime.now(UTC).isoformat(timespec="microseconds"),
        "actor_id": actor_id,
        "action": action,
        "resource": resource,
        "outcome": outcome,
        "details": json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
        "ip": ip,
    }
    entry = AuditLog(**fields, prev_hash=prev, entry_hash=_digest(prev, fields))
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> dict[str, Any]:
    prev = GENESIS
    count = 0
    for row in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        if row.prev_hash != prev or not hmac.compare_digest(row.entry_hash, _digest(prev, _payload(row))):
            return {"valid": False, "entries": count, "first_invalid_id": row.id, "head_hash": None}
        prev = row.entry_hash
        count += 1
    return {"valid": True, "entries": count, "first_invalid_id": None, "head_hash": prev}
