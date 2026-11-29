
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, ConfigDict, field_validator


IndicatorType = Literal["url", "domain", "phone", "email", "brand"]


class UrlCheck(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


class DomainCheck(BaseModel):
    domain: str = Field(min_length=3, max_length=255)


class PhoneCheck(BaseModel):
    phone: str = Field(min_length=7, max_length=20)


class MessageCheck(BaseModel):
    text: str = Field(min_length=5, max_length=10000)
    sender: str | None = None


class ScanIn(BaseModel):
    """What the frontend scanner box sends."""
    input: str = Field(min_length=3, max_length=10000)


class SignalOut(BaseModel):
    code: str
    weight: int
    detail: str
    source: str


class CheckResult(BaseModel):
    target: str
    risk_score: int
    risk_level: Literal["low", "medium", "high", "critical"]
    signals: list[SignalOut]
    recommendations: list[str]
    providers_used: list[str]
    ai: dict = Field(default_factory=dict)


class ScanResult(CheckResult):
    input_type: Literal["url", "domain", "phone", "email", "message"]
    verdict: str


class IndicatorIn(BaseModel):
    type: IndicatorType
    value: str = Field(min_length=2, max_length=512)
    category: str = Field(default="scam", max_length=100)


class IndicatorOut(IndicatorIn):
    id: int
    source: str
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class ReportIn(BaseModel):
    """Matches the Report page form."""
    category: str = Field(min_length=2, max_length=100)
    indicator: str = Field(min_length=2, max_length=512)
    details: str = Field(min_length=3, max_length=5000)
    reporter_contact: str | None = Field(default=None, max_length=128)
    amount_lost: int | None = Field(default=None, ge=0)


class ReportReceipt(BaseModel):
    id: int
    status: str
    message: str = "Report received and queued for admin verification."


class ReportOut(BaseModel):
    id: int
    category: str
    indicator: str
    details: str
    status: str
    date: str
    created_at: datetime
    indicators: list[dict]
    review_note: str | None = None


class ReportReview(BaseModel):
    status: Literal["Verified", "Rejected"]
    review_note: str | None = None


# First authentication stage: email and password
class LoginIn(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()

# Second authentication stage: OTP verification
class OTPVerifyIn(BaseModel):
    challenge_id: int = Field(gt=0)
    otp: str = Field(pattern=r"^[0-9]{6}$")


# Administrator management

class AdminCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class AdminOut(BaseModel):
    id: int
    email: str
    role: str
    is_active: bool
    must_change_password: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)
