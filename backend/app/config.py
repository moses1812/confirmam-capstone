
import secrets

from pydantic_settings import BaseSettings, SettingsConfigDict


WEAK_PASSCODES = {
    "", "admin", "admin123", "password", "passw0rd",
    "123456", "12345678", "changeme", "change-me", "letmein"
}

DEFAULT_SECRETS = {
    "", "change-this-secret-key",
    "put-a-long-random-string-here", "change-me", "changeme", "secret"
}

DEFAULT_API_KEYS = {
    "", "change-me", "change-me-long-random-string",
    "changeme", "testkey"
}

_RUNTIME_SECRET = secrets.token_urlsafe(48)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )

    # Application
    app_env: str = "development"
    database_url: str = "sqlite:///./confirmam.db"

    # Legacy passcode setting (kept temporarily for compatibility).
    # The new authentication flow will not use this for dashboard login.
    admin_passcode: str = ""

    # Session and API security
    secret_key: str = ""
    admin_api_key: str = ""

    # Admin email authentication
    admin_session_minutes: int = 30
    login_rate_limit_attempts: int = 5
    login_rate_limit_window_seconds: int = 300

    # OTP configuration
    otp_expiry_minutes: int = 5
    otp_max_attempts: int = 5
    otp_resend_cooldown_seconds: int = 60

    # Resend email configuration
    resend_api_key: str = ""
    resend_from_email: str = ""

    # CORS and demo settings
    cors_origins: str = "*"
    enable_demo_seed: bool = False

    # Threat intelligence providers
    google_safe_browsing_key: str = ""
    virustotal_key: str = ""
    urlhaus_auth_key: str = ""
    ipqs_key: str = ""

    # Network and feed settings
    http_timeout: float = 8.0
    load_feeds_on_start: bool = True
    feed_refresh_hours: int = 24

    # Phone intelligence
    phone_list_enabled: bool = True
    phone_list_refresh_hours: int = 12

    @property
    def admin_login_enabled(self) -> bool:
        """Legacy passcode check; replaced by database admin accounts."""
        return (
            len(self.admin_passcode) >= 10
            and self.admin_passcode.lower() not in WEAK_PASSCODES
        )

    @property
    def api_key_enabled(self) -> bool:
        return (
            len(self.admin_api_key) >= 20
            and self.admin_api_key.lower() not in DEFAULT_API_KEYS
        )

    @property
    def resend_configured(self) -> bool:
        return bool(
    self.resend_api_key.strip()
    and self.resend_from_email.strip()
)

    @property
    def signing_key(self) -> str:
        valid = (
            len(self.secret_key) >= 32
            and self.secret_key.lower() not in DEFAULT_SECRETS
        )
        return self.secret_key if valid else _RUNTIME_SECRET

    @property
    def cors_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ] or ["*"]

    def problems(self) -> list[str]:
        out = []

        if not self.secret_key or len(self.secret_key) < 32:
            out.append(
                "SECRET_KEY is missing or too short. "
                "A secure key of at least 32 characters is required."
            )
        elif self.secret_key.lower() in DEFAULT_SECRETS:
            out.append("SECRET_KEY uses an unsafe default value.")

        if self.admin_api_key and not self.api_key_enabled:
            out.append(
                "ADMIN_API_KEY is too short or uses a default value. "
                "X-API-Key access is disabled."
            )

        if not self.resend_configured:
            out.append(
                "Resend is not fully configured. "
                "Admin OTP emails cannot be sent."
            )

        if self.cors_origins.strip() == "*":
            out.append(
                "CORS_ORIGINS allows every website. "
                "Restrict this to trusted origins before deployment."
            )

        if self.otp_expiry_minutes < 1:
            out.append("OTP_EXPIRY_MINUTES must be at least 1.")

        if self.otp_max_attempts < 1:
            out.append("OTP_MAX_ATTEMPTS must be at least 1.")

        if self.admin_session_minutes < 1:
            out.append("ADMIN_SESSION_MINUTES must be at least 1.")

        if self.login_rate_limit_attempts < 1:
            out.append("LOGIN_RATE_LIMIT_ATTEMPTS must be at least 1.")

        if self.login_rate_limit_window_seconds < 1:
            out.append("LOGIN_RATE_LIMIT_WINDOW_SECONDS must be at least 1.")

        if self.otp_resend_cooldown_seconds < 1:
            out.append("OTP_RESEND_COOLDOWN_SECONDS must be at least 1.")

        return out


settings = Settings()
