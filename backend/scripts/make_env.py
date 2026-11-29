
"""Create secure environment settings and provision the first admin.

Run from the backend directory:
python -m scripts.make_env
"""

import getpass
import re
import secrets
import sys
from pathlib import Path

from argon2 import PasswordHasher


ENV = Path(__file__).resolve().parent.parent / ".env"

DEFAULTS: dict[str, str] = {
    "APP_ENV": "development",
    "DATABASE_URL": "sqlite:///./confirmam.db",
    "ADMIN_PASSCODE": "",
    "SECRET_KEY": "",
    "ADMIN_API_KEY": "",
    "ADMIN_SESSION_MINUTES": "30",
    "LOGIN_RATE_LIMIT_ATTEMPTS": "5",
    "LOGIN_RATE_LIMIT_WINDOW_SECONDS": "300",
    "OTP_EXPIRY_MINUTES": "5",
    "OTP_MAX_ATTEMPTS": "5",
    "OTP_RESEND_COOLDOWN_SECONDS": "60",
    "CORS_ORIGINS": "*",
    "ENABLE_DEMO_SEED": "false",
    "RESEND_API_KEY": "",
    "RESEND_FROM_EMAIL": "",
    "GOOGLE_SAFE_BROWSING_KEY": "",
    "VIRUSTOTAL_KEY": "",
    "URLHAUS_AUTH_KEY": "",
    "IPQS_KEY": "",
    "HTTP_TIMEOUT": "8.0",
    "LOAD_FEEDS_ON_START": "true",
    "FEED_REFRESH_HOURS": "24",
    "PHONE_LIST_ENABLED": "true",
    "PHONE_LIST_REFRESH_HOURS": "12",
}

WEAK_SECRETS = {
    "",
    "change-this-secret-key",
    "put-a-long-random-string-here",
    "change-me",
    "changeme",
    "secret",
}

hasher = PasswordHasher()


def read_env():
    """Read existing environment values."""
    values = {}

    if ENV.exists():
        for line in ENV.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue

            match = re.match(r"^\s*([A-Z_]+)\s*=\s*(.*?)\s*$", line)

            if match:
                values[match.group(1)] = match.group(2).strip("\"'")

    return values


def write_env(values):
    """Write environment settings."""
    lines = [
        "# Confirm Am settings.",
        "# Never share or commit this file.",
        "",
    ]

    for key, value in values.items():
        lines.append(f"{key}={value}")

    ENV.write_text("\n".join(lines) + "\n", encoding="utf-8")


def prepare_environment():
    current = read_env()
    values = {**DEFAULTS, **current}

    secret_key = values.get("SECRET_KEY", "")

    if (
        len(secret_key) < 32
        or secret_key.lower() in WEAK_SECRETS
    ):
        values["SECRET_KEY"] = secrets.token_urlsafe(48)

    api_key = values.get("ADMIN_API_KEY", "")

    if api_key and len(api_key) < 20:
        values["ADMIN_API_KEY"] = ""

    write_env(values)

    print(f"\nEnvironment settings saved to: {ENV}")
    print("Existing configuration values have been preserved.")

    return values


def create_first_admin():
    # Import after .env has been written so settings load correctly.
    from app.db import Base, SessionLocal, engine
    from app.models import AdminUser

    print("\n--- Confirm Am Administrator Setup ---")

    email = input("Administrator email: ").strip().lower()

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        sys.exit("Please enter a valid email address.")

    Base.metadata.create_all(bind=engine)

    db = SessionLocal()

    try:
        existing = (
            db.query(AdminUser)
            .filter(AdminUser.email == email)
            .first()
        )

        if existing:
            sys.exit(
                "An administrator with this email already exists. "
                "No account was created."
            )

        password = getpass.getpass(
            "Choose administrator password (12+ characters): "
        )

        if len(password) < 12:
            sys.exit("Password must contain at least 12 characters.")

        confirmation = getpass.getpass("Repeat password: ")

        if password != confirmation:
            sys.exit("Passwords do not match.")

        admin = AdminUser(
            email=email,
            password_hash=hasher.hash(password),
            is_active=True,
        )

        db.add(admin)
        db.commit()

        print("\nAdministrator account created successfully.")
        print(f"Administrator email: {email}")
        print("Password stored as an Argon2 hash.")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def main():
    prepare_environment()
    create_first_admin()

    print("\nSetup complete.")
    print("Keep your .env file private.")
    print("Never commit it to GitHub.")


if __name__ == "__main__":
    main()
