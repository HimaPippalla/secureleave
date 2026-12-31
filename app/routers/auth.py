from datetime import timedelta
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import audit
from ..config import get_settings
from ..database import get_db
from ..deps import get_current_user
from ..models import RefreshToken, User, as_utc, utcnow
from ..ratelimit import client_ip, rate_limit
from ..schemas import ChangePasswordIn, LoginIn, RefreshIn, RegisterIn, TokenOut, UserOut
from ..security import (
    DUMMY_HASH,
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

# One message for every login failure: unknown user, bad password, locked, disabled.
INVALID_CREDENTIALS = HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
INVALID_REFRESH = HTTPException(401, "Invalid refresh token", headers={"WWW-Authenticate": "Bearer"})


def _issue_tokens(db: Session, user: User, family_id: str | None = None) -> TokenOut:
    s = get_settings()
    raw = generate_refresh_token()
    db.add(RefreshToken(
        user_id=user.id,
        family_id=family_id or str(uuid4()),
        token_hash=hash_token(raw),  # only the hash is stored
        expires_at=utcnow() + timedelta(days=s.refresh_token_days),
    ))
    access, expires_in = create_access_token(user)
    return TokenOut(access_token=access, refresh_token=raw, expires_in=expires_in)


def _revoke_family(db: Session, family_id: str) -> None:
    db.execute(update(RefreshToken).where(RefreshToken.family_id == family_id).values(revoked=True))


def _revoke_all(db: Session, user_id: str) -> None:
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id).values(revoked=True))


@router.post("/register", response_model=UserOut, status_code=201,
             dependencies=[Depends(rate_limit("register", "login_rate_limit"))])
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    s = get_settings()
    email = body.email.lower()
    if s.allowed_email_domain and not email.endswith("@" + s.allowed_email_domain.lower()):
        raise HTTPException(403, "Registration is restricted to institutional email addresses")
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "Email already registered")
    # role/manager are never client-controlled: everybody starts as an employee.
    user = User(email=email, full_name=body.full_name, password_hash=hash_password(body.password))
    db.add(user)
    db.flush()
    audit.record(db, action="auth.register", actor_id=user.id, resource=f"user:{user.id}",
                 ip=client_ip(request))
    db.commit()
    return user


@router.post("/login", response_model=TokenOut,
             dependencies=[Depends(rate_limit("login", "login_rate_limit"))])
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    s = get_settings()
    ip = client_ip(request)
    now = utcnow()
    user = db.scalar(select(User).where(User.email == body.email.lower()))

    if user is None:
        verify_password(DUMMY_HASH, body.password)  # equalise timing
        audit.record(db, action="auth.login", outcome="failure",
                     details={"reason": "unknown_user"}, ip=ip)
        db.commit()
        raise INVALID_CREDENTIALS

    if user.locked_until and as_utc(user.locked_until) > now:
        verify_password(DUMMY_HASH, body.password)
        audit.record(db, action="auth.login", actor_id=user.id, outcome="failure",
                     details={"reason": "account_locked"}, ip=ip)
        db.commit()
        raise INVALID_CREDENTIALS

    if not verify_password(user.password_hash, body.password) or not user.is_active:
        user.failed_attempts += 1
        details = {"reason": "bad_password" if user.is_active else "inactive"}
        if user.failed_attempts >= s.max_failed_logins:
            user.locked_until = now + timedelta(minutes=s.lockout_minutes)
            user.failed_attempts = 0
            details["lockout"] = True  # type: ignore[assignment]
        audit.record(db, action="auth.login", actor_id=user.id, outcome="failure",
                     details=details, ip=ip)
        db.commit()
        raise INVALID_CREDENTIALS

    user.failed_attempts = 0
    user.locked_until = None
    if password_needs_rehash(user.password_hash):  # transparently upgrade old hash params
        user.password_hash = hash_password(body.password)
    tokens = _issue_tokens(db, user)
    audit.record(db, action="auth.login", actor_id=user.id, ip=ip)
    db.commit()
    return tokens


@router.post("/refresh", response_model=TokenOut,
             dependencies=[Depends(rate_limit("refresh", "login_rate_limit"))])
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(body.refresh_token)))
    if rt is None:
        raise INVALID_REFRESH
    if rt.revoked:
        raise INVALID_REFRESH

    # Atomic "claim": only one concurrent request can flip used False -> True.
    claimed = db.execute(
        update(RefreshToken).where(RefreshToken.id == rt.id, RefreshToken.used.is_(False)).values(used=True)
    ).rowcount
    if claimed != 1:
        # A rotated token came back => it was stolen or replayed. Kill the whole family.
        _revoke_family(db, rt.family_id)
        audit.record(db, action="auth.refresh_reuse_detected", actor_id=rt.user_id,
                     outcome="denied", details={"family": rt.family_id}, ip=ip)
        db.commit()
        raise INVALID_REFRESH

    user = db.get(User, rt.user_id)
    if as_utc(rt.expires_at) < utcnow() or user is None or not user.is_active:
        db.commit()
        raise INVALID_REFRESH
    tokens = _issue_tokens(db, user, family_id=rt.family_id)
    audit.record(db, action="auth.refresh", actor_id=user.id, ip=ip)
    db.commit()
    return tokens


@router.post("/logout", status_code=204)
def logout(body: RefreshIn, request: Request, user: User = Depends(get_current_user),
           db: Session = Depends(get_db)):
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(body.refresh_token)))
    if rt is not None and rt.user_id == user.id:
        _revoke_family(db, rt.family_id)
    audit.record(db, action="auth.logout", actor_id=user.id, ip=client_ip(request))
    db.commit()
    return Response(status_code=204)  # same answer whether or not the token existed


@router.post("/logout-all", status_code=204)
def logout_all(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.token_version += 1  # invalidates every outstanding access token
    _revoke_all(db, user.id)
    audit.record(db, action="auth.logout_all", actor_id=user.id, ip=client_ip(request))
    db.commit()
    return Response(status_code=204)


@router.post("/change-password", status_code=204,
             dependencies=[Depends(rate_limit("chpw", "login_rate_limit"))])
def change_password(body: ChangePasswordIn, request: Request, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    if not verify_password(user.password_hash, body.current_password):
        audit.record(db, action="auth.change_password", actor_id=user.id, outcome="failure",
                     ip=client_ip(request))
        db.commit()
        raise HTTPException(403, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    _revoke_all(db, user.id)
    audit.record(db, action="auth.change_password", actor_id=user.id, ip=client_ip(request))
    db.commit()
    return Response(status_code=204)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
