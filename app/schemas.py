"""Request/response models. Inputs use extra="forbid" => mass-assignment is impossible:
a client can never set role, status, user_id, etc. by adding fields to a request."""

import re
from datetime import UTC, date, datetime, timedelta
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from .models import LeaveStatus, LeaveType, Role

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(value: str) -> str:
    value = value.strip()
    if _CTRL.search(value):
        raise ValueError("control characters are not allowed")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


def _check_password_strength(pw: str) -> str:
    if not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        raise ValueError("password must contain letters and digits")
    return pw


# ---------- auth ----------
class RegisterIn(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=12, max_length=128)

    _name = field_validator("full_name")(_clean)
    _pw = field_validator("password")(_check_password_strength)

    @model_validator(mode="after")
    def _pw_not_email(self) -> "RegisterIn":
        if self.email.split("@")[0].lower() in self.password.lower():
            raise ValueError("password must not contain your email name")
        return self


class LoginIn(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)  # cap => no giant-input hashing DoS


class RefreshIn(StrictModel):
    refresh_token: str = Field(min_length=20, max_length=200)


class ChangePasswordIn(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    _pw = field_validator("new_password")(_check_password_strength)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class UserOut(ORMModel):
    id: str
    email: str
    full_name: str
    role: Role
    manager_id: str | None
    is_active: bool


class UserAdminUpdate(StrictModel):
    role: Role | None = None
    manager_id: UUID | None = None  # explicit null clears the manager
    is_active: bool | None = None


# ---------- leaves ----------
class LeaveCreate(StrictModel):
    leave_type: LeaveType
    start_date: date
    end_date: date
    reason: str = Field(min_length=3, max_length=500)

    _reason = field_validator("reason")(_clean)

    @model_validator(mode="after")
    def _dates(self) -> "LeaveCreate":
        today = datetime.now(UTC).date()
        if self.end_date < self.start_date:
            raise ValueError("end_date must be on or after start_date")
        if (self.end_date - self.start_date).days > 60:
            raise ValueError("a single request cannot exceed 60 days")
        if self.start_date < today - timedelta(days=30) or self.start_date > today + timedelta(days=365):
            raise ValueError("start_date outside the allowed window")
        return self


class DecisionIn(StrictModel):
    action: Literal["approve", "reject"]
    comment: str | None = Field(default=None, max_length=300)

    @field_validator("comment")
    @classmethod
    def _comment(cls, v: str | None) -> str | None:
        return _clean(v) if v else v


class LeaveOut(ORMModel):
    id: str
    user_id: str
    leave_type: LeaveType
    start_date: date
    end_date: date
    reason: str
    status: LeaveStatus
    manager_decided_by: str | None
    manager_decided_at: datetime | None
    manager_comment: str | None
    hr_decided_by: str | None
    hr_decided_at: datetime | None
    hr_comment: str | None
    created_at: datetime


class AuditOut(ORMModel):
    id: int
    ts: str
    actor_id: str | None
    action: str
    resource: str | None
    outcome: str
    details: str
    ip: str | None
