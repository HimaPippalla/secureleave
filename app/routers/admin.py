from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..deps import deny, require_roles
from ..models import AuditLog, RefreshToken, Role, User
from ..ratelimit import client_ip
from ..schemas import AuditOut, UserAdminUpdate, UserOut

router = APIRouter(prefix="/admin", tags=["admin"])
HR = Depends(require_roles(Role.hr))


@router.get("/users", response_model=list[UserOut])
def list_users(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100_000),
               _: User = HR, db: Session = Depends(get_db)):
    return db.scalars(select(User).order_by(User.created_at).limit(limit).offset(offset)).all()


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: UUID, body: UserAdminUpdate, request: Request, actor: User = HR,
                db: Session = Depends(get_db)):
    target = db.get(User, str(user_id))
    if target is None:
        raise HTTPException(404, "User not found")
    sent = body.model_fields_set
    res = f"user:{target.id}"

    if target.id == actor.id and sent & {"role", "is_active", "manager_id"}:
        deny(db, request, actor, "self_privilege_change", res)  # no self-promotion / self-lockout

    changes: dict[str, object] = {}
    if "role" in sent:
        if body.role is None:
            raise HTTPException(422, "role cannot be null")
        if target.role == Role.manager and body.role != Role.manager:
            reports = db.scalar(select(func.count()).select_from(User).where(User.manager_id == target.id))
            if reports:
                raise HTTPException(409, "Reassign this manager's reports first")
        target.role = body.role
        changes["role"] = body.role.value
    if "manager_id" in sent:
        if body.manager_id is None:
            target.manager_id = None
        else:
            mgr = db.get(User, str(body.manager_id))
            if (mgr is None or not mgr.is_active or mgr.role != Role.manager
                    or mgr.id == target.id or mgr.manager_id == target.id):
                raise HTTPException(422, "manager_id must reference another active manager")
            target.manager_id = mgr.id
        changes["manager_id"] = target.manager_id
    if "is_active" in sent:
        if body.is_active is None:
            raise HTTPException(422, "is_active cannot be null")
        if target.is_active and not body.is_active:
            target.token_version += 1  # kill live access tokens immediately
            db.execute(update(RefreshToken).where(RefreshToken.user_id == target.id).values(revoked=True))
        target.is_active = body.is_active
        changes["is_active"] = body.is_active

    audit.record(db, action="admin.user_update", actor_id=actor.id, resource=res,
                 details=changes, ip=client_ip(request))
    db.commit()
    return target


@router.get("/audit", response_model=list[AuditOut])
def read_audit(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000),
               _: User = HR, db: Session = Depends(get_db)):
    return db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()


@router.get("/audit/verify")
def verify_audit(_: User = HR, db: Session = Depends(get_db)):
    return audit.verify_chain(db)
