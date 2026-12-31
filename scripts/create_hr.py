"""Bootstrap the first HR account (there is no public way to become HR).

    HR_EMAIL=hr@college.edu python -m scripts.create_hr      # prompts for the password
"""

import getpass
import os
import sys

from app import audit
from app.database import Base, SessionLocal, engine
from app.models import Role, User
from app.security import hash_password


def main() -> None:
    email = os.environ.get("HR_EMAIL") or input("HR email: ").strip()
    password = os.environ.get("HR_PASSWORD") or getpass.getpass("Password (min 12 chars): ")
    if len(password) < 12:
        sys.exit("Password must be at least 12 characters")
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.query(User).filter(User.email == email.lower()).first():
            sys.exit("User already exists")
        user = User(email=email.lower(), full_name="HR Admin", role=Role.hr,
                    password_hash=hash_password(password))
        db.add(user)
        db.flush()
        audit.record(db, action="bootstrap.create_hr", actor_id=user.id, resource=f"user:{user.id}")
        db.commit()
    print(f"Created HR user {email}")


if __name__ == "__main__":
    main()
