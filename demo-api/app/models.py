"""Strict Pydantic v2 request and response contracts for EuroShield SEPA API."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

IBAN_PATTERN = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
DANGEROUS_PATTERN = re.compile(
    r"(<\s*script|javascript:|onerror\s*=|onload\s*=|--\s*$|;\s*drop\s+table|\bunion\s+select\b)",
    re.IGNORECASE,
)


class ErrorDetailResponse(BaseModel):
    """Standardized sanitized error contract (zero internal stack leakage)."""

    model_config = ConfigDict(extra="forbid")

    error_code: str = Field(..., examples=["UNAUTHORIZED", "FORBIDDEN_BOLA", "VALIDATION_ERROR"])
    message: str = Field(..., examples=["Authentication credentials were not provided."])
    request_id: str = Field(..., examples=["req-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"])
    timestamp: str = Field(..., examples=["2026-12-11T16:00:00Z"])


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["healthy"]
    service: str
    version: str
    environment: str
    uptime_seconds: float
    timestamp: str


class ServiceMetaResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: str
    version: str
    openapi_url: str
    security_controls: list[str]
    sla_targets: dict[str, str]


class TokenRequest(BaseModel):
    """Credentials payload for JWT Bearer issuance. Forbids mass-assignment fields."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=120, examples=["customer.alice@euroshield.eu"])
    password: str = Field(..., min_length=6, max_length=128, examples=["EuroShield!Alice2026"])

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if DANGEROUS_PATTERN.search(cleaned):
            raise ValueError("Invalid characters detected in email field.")
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Invalid email address format.")
        return cleaned


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: Literal["Bearer"]
    expires_in: int
    user_id: str
    role: Literal["customer", "admin"]


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    email: str
    full_name: str
    role: Literal["customer", "admin"]
    primary_account_id: str | None


class AccountResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: str
    owner_user_id: str
    owner_name: str
    iban: str
    bic: str
    currency: Literal["EUR"]
    balance: float
    status: Literal["ACTIVE", "FROZEN"]
    updated_at: str


class AccountListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    accounts: list[AccountResponse]


class TransferCreateRequest(BaseModel):
    """SEPA Credit Transfer creation contract with strict validation and extra='forbid'."""

    model_config = ConfigDict(extra="forbid")

    source_account_id: str = Field(..., min_length=5, max_length=32, examples=["ACC-DE-1001"])
    recipient_iban: str = Field(..., min_length=15, max_length=34, examples=["DE44500105175407324931"])
    recipient_name: str = Field(..., min_length=2, max_length=80, examples=["Bob Becker GmbH"])
    amount: float = Field(..., gt=0, le=50000.0, examples=[125.50])
    currency: Literal["EUR"] = "EUR"
    reference: str = Field(
        default="SEPA Instant Invoice Settlement",
        min_length=3,
        max_length=140,
    )
    idempotency_key: str | None = Field(default=None, min_length=6, max_length=64)

    @field_validator("recipient_iban")
    @classmethod
    def validate_iban(cls, value: str) -> str:
        normalized = value.replace(" ", "").upper()
        if not IBAN_PATTERN.match(normalized):
            raise ValueError("Invalid ISO 13616 IBAN format.")
        return normalized

    @field_validator("recipient_name", "reference")
    @classmethod
    def reject_injection_payloads(cls, value: str) -> str:
        cleaned = value.strip()
        if DANGEROUS_PATTERN.search(cleaned):
            raise ValueError("Input contains disallowed script or SQL control patterns.")
        return cleaned

    @field_validator("amount")
    @classmethod
    def round_currency_amount(cls, value: float) -> float:
        rounded = round(value, 2)
        if abs(rounded - value) > 1e-6:
            raise ValueError("EUR amount must have at most 2 decimal places.")
        return rounded


class TransferCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        default="Customer requested SEPA recall",
        min_length=3,
        max_length=140,
    )

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if DANGEROUS_PATTERN.search(cleaned):
            raise ValueError("Reason contains disallowed control patterns.")
        return cleaned


class TransferResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transfer_id: str
    source_account_id: str
    owner_user_id: str
    recipient_iban: str
    recipient_name: str
    amount: float
    currency: Literal["EUR"]
    reference: str
    status: Literal["PENDING", "SETTLED", "CANCELLED"]
    idempotency_key: str | None
    created_at: str
    updated_at: str


class TransferListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    transfers: list[TransferResponse]


class AuditLogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    actor_user_id: str
    action: str
    resource_id: str
    outcome: Literal["SUCCESS", "DENIED"]
    timestamp: str


class AuditLogListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    events: list[AuditLogEntry]
