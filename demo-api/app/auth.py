"""JWT Bearer authentication and role-based authorization dependencies."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

import jwt
from fastapi import Depends, Header

from app.config import load_settings
from app.store import STORE, UserRecord


class ApiAuthError(Exception):
    """Structured authentication/authorization exception converted to sanitized JSON."""

    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message


def create_access_token(user: UserRecord) -> tuple[str, int]:
    """Issue a signed HS256 JWT Bearer token with standard security claims."""
    settings = load_settings()
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.jwt_expire_minutes)
    exp = now + expires_delta
    payload = {
        "sub": user.user_id,
        "email": user.email,
        "role": user.role,
        "account_id": user.primary_account_id,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "iss": "euroshield-sepa-api",
        "jti": uuid.uuid4().hex,
    }
    encoded = jwt.encode(
        payload,
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    return encoded, int(expires_delta.total_seconds())


def decode_access_token(token: str) -> dict[str, object]:
    """Verify JWT signature, algorithm whitelist, issuer, and expiration."""
    settings = load_settings()
    try:
        decoded = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer="euroshield-sepa-api",
            options={"require": ["sub", "role", "exp", "iat", "iss"]},
        )
        return dict(decoded)
    except jwt.ExpiredSignatureError as exc:
        raise ApiAuthError(401, "TOKEN_EXPIRED", "Bearer access token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise ApiAuthError(401, "INVALID_TOKEN", "Invalid or tampered Bearer access token.") from exc


def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
) -> UserRecord:
    """FastAPI dependency enforcing valid RFC 6750 Bearer authentication."""
    if not authorization:
        raise ApiAuthError(
            401,
            "MISSING_AUTH_HEADER",
            "Missing Authorization header. Expected 'Bearer <access_token>'.",
        )
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ApiAuthError(
            401,
            "MALFORMED_AUTH_HEADER",
            "Malformed Authorization header. Expected 'Bearer <access_token>'.",
        )

    claims = decode_access_token(parts[1].strip())
    user_id = str(claims.get("sub", ""))
    user = STORE.get_user(user_id)
    if user is None:
        raise ApiAuthError(401, "USER_NOT_FOUND", "Authenticated principal no longer exists.")
    return user


def require_admin(
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> UserRecord:
    """Enforce administrative RBAC (OWASP API5:2023 BFLA mitigation)."""
    if current_user.role != "admin":
        STORE.record_audit(
            actor_user_id=current_user.user_id,
            action="ADMIN_ENDPOINT_ACCESS",
            resource_id="/api/v1/admin/audit-logs",
            outcome="DENIED",
        )
        raise ApiAuthError(
            403,
            "FORBIDDEN_BFLA",
            "Insufficient privileges: administrative role required.",
        )
    return current_user
