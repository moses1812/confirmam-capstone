
"""Email delivery through the Resend API."""

from html import escape

import httpx

from ..config import settings


RESEND_API_URL = "https://api.resend.com/emails"


async def send_email(
    recipient: str,
    subject: str,
    html: str,
) -> bool:
    """Send an email through Resend."""

    if not settings.resend_configured:
        raise RuntimeError(
            "Resend email configuration is incomplete."
        )

    payload = {
        "from": settings.resend_from_email,
        "to": [recipient],
        "subject": subject,
        "html": html,
    }

    headers = {
        "Authorization": f"Bearer {settings.resend_api_key}",
        "Content-Type": "application/json",
    }

    timeout = httpx.Timeout(
        connect=5.0,
        read=10.0,
        write=10.0,
        pool=5.0,
    )

    async with httpx.AsyncClient(
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        try:
            response = await client.post(
                RESEND_API_URL,
                json=payload,
                headers=headers,
            )
        except httpx.HTTPError as exc:
            raise RuntimeError(
                "Could not connect to the email delivery service."
            ) from exc

    if response.is_error:
        raise RuntimeError(
            f"Resend rejected the email request "
            f"(HTTP {response.status_code})."
        )

    return True


async def send_otp_email(
    recipient: str,
    otp: str,
) -> bool:
    """Send an administrator login verification code."""

    safe_otp = escape(str(otp))
    expiry = escape(str(settings.otp_expiry_minutes))

    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 520px;
                margin: auto; padding: 24px;">
        <h2>Confirm Am</h2>

        <p>A login verification code was requested for your
           administrator account.</p>

        <div style="font-size: 32px; font-weight: bold;
                    letter-spacing: 8px; padding: 20px 0;">
            {safe_otp}
        </div>

        <p>This code expires in {expiry} minutes.</p>

        <p>If you did not request this code, ignore this email.</p>
    </div>
    """

    return await send_email(
        recipient,
        "Confirm Am - Admin Login Verification",
        html,
    )


async def send_temporary_password_email(
    recipient: str,
    temporary_password: str,
) -> bool:
    """Send a newly registered administrator their temporary password."""

    safe_password = escape(str(temporary_password))

    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 520px;
                margin: auto; padding: 24px;">
        <h2>Welcome to Confirm Am</h2>

        <p>An administrator account has been created for this email address.</p>

        <p>Your temporary password is:</p>

        <div style="font-size: 20px; font-weight: bold;
                    background: #f2f2f2; padding: 16px;
                    overflow-wrap: anywhere;">
            {safe_password}
        </div>

        <p>Sign in using your registered email address and this password.</p>

        <p>You will be required to change this password after your first login.</p>

        <p>If you were not expecting this account, contact the Confirm Am owner.</p>

        <p style="color: #777; font-size: 12px;">
            Confirm Am Security Notification
        </p>
    </div>
    """

    return await send_email(
        recipient,
        "Confirm Am - Administrator Account",
        html,
    )
