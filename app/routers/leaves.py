from datetime import UTC
from datetime import datetime as _dt
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..deps import deny, get_current_user, require_roles
from ..models import LeaveRequest, LeaveStatus, Role, User
from ..ratelimit import client_ip
from ..schemas import DecisionIn, LeaveCreate, LeaveOut

router = APIRouter(prefix="/leaves", tags=["leaves"])

PENDING = (LeaveStatus.PENDING_MANAGER, LeaveStatus.PENDING_HR)
LIVE = (*PENDING, LeaveStatus.APPROVED)
MAX_PENDING_PER_USER = 10


def _now() -> _dt:
    return _dt.now(UTC)


def _can_view(user: User, leave: LeaveRequest) -> bool:
    if leave.user_id == user.id or user.role == Role.hr:
        return True
    return user.role == Role.manager and leave.owner.manager_id == user.id


def get_visible_leave(db: Session, leave_id: UUID, user: User) -> LeaveRequest:
    """Object-level authorization (BOLA/IDOR defence). Unauthorized and non-existent
    objects are indistinguishable (404) so ids can't be probed."""
    leave = db.get(LeaveRequest, str(leave_id))
    if leave is None or not _can_view(user, leave):
        raise HTTPException(404, "Leave request not found")
    return leave


@router.post("", response_model=LeaveOut, status_code=201)
def create_leave(body: LeaveCreate, request: Request, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    pending = db.scalar(select(func.count()).select_from(LeaveRequest)
                        .where(LeaveRequest.user_id == user.id, LeaveRequest.status.in_(PENDING)))
    if pending >= MAX_PENDING_PER_USER:
        raise HTTPException(429, "Too many pending requests")
    overlap = db.scalar(select(LeaveRequest.id).where(
        LeaveRequest.user_id == user.id, LeaveRequest.status.in_(LIVE),
        LeaveRequest.start_date <= body.end_date, LeaveRequest.end_date >= body.start_date).limit(1))
    if overlap:
        raise HTTPException(409, "Overlaps with an existing leave request")

    leave = LeaveRequest(
        user_id=user.id,  # always the authenticated user, never taken from the body
        leave_type=body.leave_type, start_date=body.start_date, end_date=body.end_date,
        reason=body.reason,
        status=LeaveStatus.PENDING_MANAGER if user.manager_id else LeaveStatus.PENDING_HR,
    )
    db.add(leave)
    db.flush()
    audit.record(db, action="leave.create", actor_id=user.id, resource=f"leave:{leave.id}",
                 ip=client_ip(request))
    db.commit()
    return leave


@router.get("/mine", response_model=list[LeaveOut])
def my_leaves(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100_000),
              user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = (select(LeaveRequest).where(LeaveRequest.user_id == user.id)
         .order_by(LeaveRequest.created_at.desc()).limit(limit).offset(offset))
    return db.scalars(q).all()


@router.get("/review-queue", response_model=list[LeaveOut])
def review_queue(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100_000),
                 user: User = Depends(require_roles(Role.manager, Role.hr)),
                 db: Session = Depends(get_db)):
    if user.role == Role.manager:
        q = (select(LeaveRequest).join(User, User.id == LeaveRequest.user_id)
             .where(LeaveRequest.status == LeaveStatus.PENDING_MANAGER, User.manager_id == user.id))
    else:
        q = select(LeaveRequest).where(LeaveRequest.status == LeaveStatus.PENDING_HR,
                                       LeaveRequest.user_id != user.id)
    return db.scalars(q.order_by(LeaveRequest.created_at).limit(limit).offset(offset)).all()


@router.get("/{leave_id}", response_model=LeaveOut)
def get_leave(leave_id: UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_visible_leave(db, leave_id, user)


@router.post("/{leave_id}/decision", response_model=LeaveOut)
def decide(leave_id: UUID, body: DecisionIn, request: Request,
           user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    leave = get_visible_leave(db, leave_id, user)
    res = f"leave:{leave.id}"

    if leave.user_id == user.id:  # separation of duties: no self-approval, ever
        deny(db, request, user, "self_approval", res)

    approve = body.action == "approve"
    if leave.status == LeaveStatus.PENDING_MANAGER:
        if user.role != Role.manager or leave.owner.manager_id != user.id:
            deny(db, request, user, "not_assigned_manager", res)
        expected = LeaveStatus.PENDING_MANAGER
        new_status = LeaveStatus.PENDING_HR if approve else LeaveStatus.REJECTED
        values = dict(manager_decided_by=user.id, manager_decided_at=_now(), manager_comment=body.comment)
    elif leave.status == LeaveStatus.PENDING_HR:
        if user.role != Role.hr:  # managers cannot skip ahead / HR stage is HR-only
            deny(db, request, user, "not_hr", res)
        if leave.manager_decided_by == user.id:  # same person can't clear both stages
            deny(db, request, user, "dual_stage_approval", res)
        expected = LeaveStatus.PENDING_HR
        new_status = LeaveStatus.APPROVED if approve else LeaveStatus.REJECTED
        values = dict(hr_decided_by=user.id, hr_decided_at=_now(), hr_comment=body.comment)
    else:
        raise HTTPException(409, f"Request is already {leave.status.value}")

    # Compare-and-set: if two approvers race, exactly one UPDATE matches the expected status.
    updated = db.execute(update(LeaveRequest)
                         .where(LeaveRequest.id == leave.id, LeaveRequest.status == expected)
                         .values(status=new_status, **values)).rowcount
    if updated != 1:
        db.rollback()
        raise HTTPException(409, "Request was modified concurrently")
    audit.record(db, action=f"leave.{body.action}", actor_id=user.id, resource=res,
                 details={"from": expected.value, "to": new_status.value}, ip=client_ip(request))
    db.commit()
    db.refresh(leave)
    return leave


@router.post("/{leave_id}/cancel", response_model=LeaveOut)
def cancel(leave_id: UUID, request: Request, user: User = Depends(get_current_user),
           db: Session = Depends(get_db)):
    leave = get_visible_leave(db, leave_id, user)
    if leave.user_id != user.id:  # visible (e.g. manager) but not the owner
        deny(db, request, user, "cancel_not_owner", f"leave:{leave.id}")
    updated = db.execute(update(LeaveRequest)
                         .where(LeaveRequest.id == leave.id, LeaveRequest.status.in_(PENDING))
                         .values(status=LeaveStatus.CANCELLED)).rowcount
    if updated != 1:
        db.rollback()
        raise HTTPException(409, "Only pending requests can be cancelled")
    audit.record(db, action="leave.cancel", actor_id=user.id, resource=f"leave:{leave.id}",
                 ip=client_ip(request))
    db.commit()
    db.refresh(leave)
    return leave
