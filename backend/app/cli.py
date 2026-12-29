"""Administrative bootstrap commands; run from the backend directory."""
import argparse
import getpass

from app.core.database import SessionLocal
from app.core.security import hash_password
import app.models  # noqa: F401
from app.models.user import User


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["create-admin"])
    parser.add_argument("username")
    parser.add_argument("email")
    args = parser.parse_args()
    password = getpass.getpass("Admin password (12+ characters, mixed case, number, symbol): ")
    if not 12 <= len(password) <= 128 or not (any(c.islower() for c in password) and any(c.isupper() for c in password) and any(c.isdigit() for c in password) and any(not c.isalnum() for c in password)):
        raise SystemExit("Password does not meet the required policy.")
    with SessionLocal() as db:
        username = args.username.strip().lower()
        email = args.email.strip().lower()
        if db.query(User).filter((User.username.ilike(username)) | (User.email.ilike(email))).first():
            raise SystemExit("Username or email already exists.")
        db.add(User(username=username, email=email, hashed_password=hash_password(password), role="Administrator"))
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise SystemExit("Account creation failed; check uniqueness and database migration state.") from None
    print("Administrator created.")


if __name__ == "__main__":
    main()
