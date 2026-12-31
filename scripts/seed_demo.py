"""Local demo data (HR, manager, two employees). Refuses to run in production.
Passwords are random and printed once - nothing is hard-coded."""

import secrets

from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.models import Role, User
from app.security import hash_password


def main() -> None:
    if get_settings().is_production:
        raise SystemExit("Refusing to seed demo data in production")
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        creds = []
        mgr = None
        for email, name, role in [
            ("hr@demo.example.com", "Demo HR", Role.hr),
            ("manager@demo.example.com", "Demo Manager", Role.manager),
            ("alice@demo.example.com", "Alice Student", Role.employee),
            ("bob@demo.example.com", "Bob Student", Role.employee),
        ]:
            pw = "Demo-" + secrets.token_urlsafe(12)
            u = User(email=email, full_name=name, role=role, password_hash=hash_password(pw),
                     manager_id=mgr.id if (mgr and role == Role.employee) else None)
            db.add(u)
            db.flush()
            if role == Role.manager:
                mgr = u
            creds.append((email, pw))
        db.commit()
    for email, pw in creds:
        print(f"{email:32} {pw}")


if __name__ == "__main__":
    main()
