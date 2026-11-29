
from sqlalchemy import func

from app.db import SessionLocal
from app.models import AdminUser


def promote_owner():
    db = SessionLocal()

    try:
        email = input("Enter your existing admin email: ").strip().lower()

        admin = db.query(AdminUser).filter(
            func.lower(AdminUser.email) == email
        ).first()

        if not admin:
            print("No administrator account found with that email.")
            return

        if not admin.is_active:
            print("This account is inactive. Cannot promote it.")
            return

        print(f"\nAccount found: {admin.email}")
        print(f"Current role: {admin.role}")

        confirmation = input(
            "\nType PROMOTE to make this account the Owner: "
        ).strip()

        if confirmation != "PROMOTE":
            print("Operation cancelled.")
            return

        admin.role = "owner"
        db.commit()

        print("\nSuccess! Your account is now the Confirm Am Owner.")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    promote_owner()
