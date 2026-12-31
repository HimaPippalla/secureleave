"""Authentication + role-based access control dependencies."""

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from . import audit
from .database import get_db
from .models import Role, User
from .ratelimit import client_ip
from .security import decode_access_token

_bearer = HTTPBearer(auto_error=False)
_UNAUTH = {"WWW-Authenticate": "Bearer"}


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(401, "Not authenticated", headers=_UNAUTH)
    try:
        payload = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token", headers=_UNAUTH) from None
    user = db.get(User, payload["sub"])
    if user is None or not user.is_active or payload["tv"] != user.token_version:
        raise HTTPException(401, "Invalid or expired token", headers=_UNAUTH)
    return user


def deny(db: Session, request: Request, user: User, reason: str, resource: str | None = None,
         status: int = 403, detail: str = "Forbidden"):
    """Audit-log an authorization failure, then raise. Denials are security events."""
    audit.record(db, action="authz.denied", actor_id=user.id, resource=resource,
                 outcome="denied", details={"reason": reason, "path": request.url.path},
                 ip=client_ip(request))
    db.commit()
    raise HTTPException(status, detail)


def require_roles(*roles: Role):
    def dependency(request: Request, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)) -> User:
        if user.role not in roles:
            deny(db, request, user, f"role {user.role.value} not in {[r.value for r in roles]}")
        return user

    return dependency
