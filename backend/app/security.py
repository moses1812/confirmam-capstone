
import base64
import hashlib
import hmac
import json
import time

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import AdminUser


def _sign(payload: str) -> str:
    return hmac.new(
        settings.signing_key.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()


def make_token(admin_id: int, ttl: int | None = None) -> str:
    """Create a signed session token for a verified administrator."""

    if ttl is None:
        ttl = settings.admin_session_minutes * 60

    payload_data = {
        "admin_id": admin_id,
        "exp": int(time.time()) + ttl
    }

    encoded = base64.urlsafe_b64encode(
        json.dumps(payload_data).encode()
    ).decode().rstrip("=")

    return f"{encoded}.{_sign(encoded)}"


def get_token_payload(token: str) -> dict | None:
    """Validate token signature and expiry."""

    try:
        payload, signature = token.split(".", 1)

        expected_signature = _sign(payload)

        if not hmac.compare_digest(signature, expected_signature):
            return None

        padded = payload + "=" * (-len(payload) % 4)

        data = json.loads(
            base64.urlsafe_b64decode(padded).decode()
        )

        if not isinstance(data, dict):
            return None

        admin_id = data.get("admin_id")
        expiry = data.get("exp")

        if (
            not isinstance(admin_id, int)
            or isinstance(admin_id, bool)
            or admin_id <= 0
        ):
            return None

        if (
            not isinstance(expiry, int)
            or expiry <= time.time()
        ):
            return None

        return data

    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None


def get_authenticated_admin(
    authorization: str = Header(default=""),
    db: Session = Depends(get_db)
):
    """Validate a session and retrieve its active administrator."""

    if authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        payload = get_token_payload(token)

        if payload:
            admin = db.query(AdminUser).filter(
                AdminUser.id == payload["admin_id"]
            ).first()

            if admin and admin.is_active:
                return admin

    raise HTTPException(
        status_code=401,
        detail="Admin authentication required"
    )


def require_admin(
    admin: AdminUser = Depends(get_authenticated_admin)
):
    """
    Protect normal administrator routes.
    Require the administrator to change their temporary password first.
    """

    if admin.must_change_password:
        raise HTTPException(
            status_code=403,
            detail="You must change your password before accessing the dashboard."
        )

    return {
        "admin_id": admin.id,
        "email": admin.email,
        "role": admin.role,
        "auth_method": "session"
    }


def require_password_change_auth(
    admin: AdminUser = Depends(get_authenticated_admin)
):
    """
    Allow authenticated administrators to change their password,
    including accounts that must change their temporary password.
    """

    return {
        "admin_id": admin.id,
        "email": admin.email,
        "role": admin.role,
        "auth_method": "session"
    }


def require_owner(
    current_admin: dict = Depends(require_admin)
):
    """Allow access only to the site owner."""

    if current_admin["role"] != "owner":
        raise HTTPException(
            status_code=403,
            detail="Owner permissions required"
        )

    return current_admin
