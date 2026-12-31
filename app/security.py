"""Password hashing (Argon2id) and JWT helpers."""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import get_settings
from .models import User

_ph = PasswordHasher()  # Argon2id, RFC 9106 low-memory profile defaults
# Verified against when the account doesn't exist, so response time doesn't reveal it.
DUMMY_HASH = _ph.hash(secrets.token_urlsafe(16))

_REQUIRED_CLAIMS = ["exp", "iat", "sub", "jti", "iss", "aud", "typ", "tv"]


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    return _ph.check_needs_rehash(stored_hash)


def create_access_token(user: User) -> tuple[str, int]:
    s = get_settings()
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": user.id,
        "tv": user.token_version,
        "typ": "access",
        "jti": str(uuid.uuid4()),
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
        "iat": now,
        "exp": now + timedelta(minutes=s.access_token_minutes),
    }
    # Role is deliberately NOT a claim: authorization is always evaluated against the DB.
    return jwt.encode(payload, s.secret_key, algorithm="HS256"), s.access_token_minutes * 60


def decode_access_token(token: str) -> dict[str, Any]:
    s = get_settings()
    payload = jwt.decode(
        token,
        s.secret_key,
        algorithms=["HS256"],  # explicit allow-list blocks alg=none / key-confusion
        audience=s.jwt_audience,
        issuer=s.jwt_issuer,
        options={"require": _REQUIRED_CLAIMS},
    )
    if payload.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return payload


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
