
from ast import Return
import secrets
import time
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import admin

from ..config import settings
from ..db import get_db
from ..models import AdminOTP, AdminUser
from ..schemas import LoginIn, OTPVerifyIn, PasswordChangeIn
from ..security import make_token, require_password_change_auth
from ..services.email_service import send_otp_email


router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])

password_hasher = PasswordHasher()

# Temporary in-memory IP rate limiter.
# Production should use shared persistent rate limiting.
_fails: dict[str, list[float]] = {}


def utc_now():
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    """Handle SQLite datetimes without timezone information."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def record_failed_attempt(ip: str):
    current = time.time()
    window = settings.login_rate_limit_window_seconds

    recent = [
        timestamp
        for timestamp in _fails.get(ip, [])
        if current - timestamp < window
    ]

    recent.append(current)
    _fails[ip] = recent


def check_rate_limit(ip: str):
    current = time.time()
    window = settings.login_rate_limit_window_seconds

    recent = [
        timestamp
        for timestamp in _fails.get(ip, [])
        if current - timestamp < window
    ]

    _fails[ip] = recent

    if len(recent) >= settings.login_rate_limit_attempts:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Please try again later."
        )


@router.post("/login")
async def login(
    body: LoginIn,
    request: Request,
    db: Session = Depends(get_db)
):
    """Verify administrator credentials and send an OTP."""

    ip = request.client.host if request.client else "unknown"
    check_rate_limit(ip)

    email = body.email.strip().lower()

    admin = (
        db.query(AdminUser)
        .filter(AdminUser.email == email)
        .first()
    )

    if not admin or not admin.is_active:
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    try:
        password_hasher.verify(admin.password_hash, body.password)
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        ValueError,
    ):
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    if not settings.resend_configured:
        _fails.pop(ip, None)
        token = make_token(admin_id=admin.id)
        return {
            "message": "Administrator authentication successful.",
            "token": token,
            "expires_in": settings.admin_session_minutes * 60,
            "must_change_password": admin.must_change_password,
        }


    current_time = utc_now()

    # Enforce cooldown between OTP requests for this administrator.
    latest_challenge = (
        db.query(AdminOTP)
        .filter(AdminOTP.admin_id == admin.id)
        .order_by(AdminOTP.created_at.desc())
        .first()
    )

    cooldown = settings.otp_resend_cooldown_seconds

    if latest_challenge and cooldown > 0:
        last_request = ensure_utc(latest_challenge.created_at)
        elapsed = (current_time - last_request).total_seconds()

        if elapsed < cooldown:
            remaining = max(1, int(cooldown - elapsed))

            raise HTTPException(
                status_code=429,
                detail=(
                    f"Please wait {remaining} seconds "
                    "before requesting another verification code."
                )
            )

    # Invalidate previous unused challenges.
    previous_challenges = (
        db.query(AdminOTP)
        .filter(
            AdminOTP.admin_id == admin.id,
            AdminOTP.consumed_at.is_(None)
        )
        .all()
    )

    for previous in previous_challenges:
        previous.consumed_at = current_time

    # Generate a cryptographically secure six-digit OTP.
    otp = f"{secrets.randbelow(1_000_000):06d}"

    challenge = AdminOTP(
        admin_id=admin.id,
        otp_hash=password_hasher.hash(otp),
        expires_at=current_time + timedelta(
            minutes=settings.otp_expiry_minutes
        ),
        attempts=0,
    )

    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    try:
        await send_otp_email(admin.email, otp)
    except Exception:
        challenge.consumed_at = utc_now()
        db.commit()

        raise HTTPException(
            status_code=503,
            detail=(
                "Unable to send the verification email. "
                "Please try again later."
            )
        )

    _fails.pop(ip, None)

    return {
        "message": "Verification code sent to your administrator email.",
        "challenge_id": challenge.id,
        "expires_in": settings.otp_expiry_minutes * 60,
    }



@router.post("/verify-otp")
def verify_otp(
    body: OTPVerifyIn,
    request: Request,
    db: Session = Depends(get_db)
):
    """Verify the OTP and issue an administrator session."""

    ip = request.client.host if request.client else "unknown"
    check_rate_limit(ip)

    challenge = (
        db.query(AdminOTP)
        .filter(AdminOTP.id == body.challenge_id)
        .first()
    )

    if not challenge or challenge.consumed_at is not None:
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired verification challenge."
        )

    current_time = utc_now()

    if ensure_utc(challenge.expires_at) <= current_time:
        challenge.consumed_at = current_time
        db.commit()
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=401,
            detail="Verification code has expired. Please sign in again."
        )

    if challenge.attempts >= settings.otp_max_attempts:
        challenge.consumed_at = current_time
        db.commit()
        record_failed_attempt(ip)
        raise HTTPException(
            status_code=429,
            detail="Maximum verification attempts reached. Please sign in again."
        )

    challenge.attempts += 1
    db.commit()

    try:
        password_hasher.verify(challenge.otp_hash, body.otp)
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        ValueError,
    ):
        record_failed_attempt(ip)

        if challenge.attempts >= settings.otp_max_attempts:
            challenge.consumed_at = utc_now()
            db.commit()
            raise HTTPException(
                status_code=429,
                detail="Maximum verification attempts reached. Please sign in again."
            )

        raise HTTPException(
            status_code=401,
            detail="Incorrect verification code."
        )

    admin = (
        db.query(AdminUser)
        .filter(
            AdminUser.id == challenge.admin_id,
            AdminUser.is_active.is_(True)
        )
        .first()
    )

    if not admin:
        challenge.consumed_at = utc_now()
        db.commit()
        raise HTTPException(
            status_code=401,
            detail="Administrator account is unavailable."
        )

    challenge.consumed_at = utc_now()
    db.commit()

    _fails.pop(ip, None)

    token = make_token(admin_id=admin.id)

    return {
        "message": "Administrator authentication successful.",
        "token": token,
        "expires_in": settings.admin_session_minutes * 60,
        "must_change_password": admin.must_change_password,
    }


@router.post("/change-password")
def change_password(
    body: PasswordChangeIn,
    current_admin: dict = Depends(require_password_change_auth),
    db: Session = Depends(get_db)
):
    """Allow an authenticated administrator to change their password."""

    admin = db.query(AdminUser).filter(
        AdminUser.id == current_admin["admin_id"],
        AdminUser.is_active.is_(True)
    ).first()

    if not admin:
        raise HTTPException(
            status_code=401,
            detail="Administrator account is unavailable."
        )

    try:
        password_hasher.verify(
            admin.password_hash,
            body.current_password
        )
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
        ValueError,
    ):
        raise HTTPException(
            status_code=400,
            detail="Current password is incorrect."
        )

    if body.current_password == body.new_password:
        raise HTTPException(
            status_code=400,
            detail="Your new password must be different."
        )

    admin.password_hash = password_hasher.hash(body.new_password)
    admin.must_change_password = False

    db.commit()

    return {
        "message": "Password changed successfully.",
        "must_change_password": False
    }
