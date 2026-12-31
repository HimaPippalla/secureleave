import os
import secrets
import tempfile

# Environment must be set before the app is imported.
_tmp = tempfile.mkdtemp()
os.environ.update(
    ENV="test",
    DATABASE_URL=f"sqlite:///{_tmp}/test.db",
    SECRET_KEY=secrets.token_hex(32),
    AUDIT_HMAC_KEY=secrets.token_hex(32),
    GLOBAL_RATE_LIMIT="100000",
)

from datetime import UTC, datetime, timedelta  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Role, User  # noqa: E402
from app.ratelimit import limiter  # noqa: E402
from app.security import create_access_token, hash_password  # noqa: E402

TEST_PW = "Pw-" + secrets.token_hex(8) + "-A1"
_TEST_PW_HASH = hash_password(TEST_PW)  # hash once; Argon2 is deliberately slow


@pytest.fixture(autouse=True)
def _clean_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    yield


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


@pytest.fixture
def client():
    return TestClient(app)


class Factory:
    def __init__(self, db):
        self.db = db
        self._n = 0

    def user(self, role=Role.employee, manager=None, active=True, email=None) -> User:
        self._n += 1
        u = User(
            email=email or f"user{self._n}@example.com",
            full_name=f"User {self._n}",
            password_hash=_TEST_PW_HASH,
            role=role,
            manager_id=manager.id if manager else None,
            is_active=active,
        )
        self.db.add(u)
        self.db.commit()
        return u

    @staticmethod
    def auth(user: User) -> dict[str, str]:
        token, _ = create_access_token(user)
        return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def make(db):
    return Factory(db)


def leave_payload(offset_days: int = 5, length: int = 2, **overrides):
    start = datetime.now(UTC).date() + timedelta(days=offset_days)
    body = {
        "leave_type": "casual",
        "start_date": start.isoformat(),
        "end_date": (start + timedelta(days=length - 1)).isoformat(),
        "reason": "Family function",
    }
    body.update(overrides)
    return body
