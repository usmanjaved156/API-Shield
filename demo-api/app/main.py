"""EuroShield SEPA Core Ledger REST API — deterministic target for CI Quality Gates."""

from __future__ import annotations

import time
import uuid
from typing import Annotated

from fastapi import Depends, FastAPI, Header, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.auth import ApiAuthError, create_access_token, get_current_user, require_admin
from app.config import load_settings
from app.middleware import RATE_LIMITER, ApiShieldSecurityMiddleware
from app.models import (
    AccountListResponse,
    AccountResponse,
    AuditLogEntry,
    AuditLogListResponse,
    ErrorDetailResponse,
    HealthResponse,
    ServiceMetaResponse,
    TokenRequest,
    TokenResponse,
    TransferCancelRequest,
    TransferCreateRequest,
    TransferListResponse,
    TransferResponse,
    UserProfileResponse,
)
from app.store import STORE, AccountRecord, TransferRecord, UserRecord, utc_iso_now

PROCESS_START_MONOTONIC = time.monotonic()

app = FastAPI(
    title="EuroShield SEPA Core Ledger API",
    description=(
        "Self-contained European SEPA digital banking REST API designed for automated "
        "Functional Contract (Postman/Newman), Load Performance (Apache JMeter), and "
        "OWASP API Security Top 10 CI/CD Quality Gate verification."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Strict explicit CORS policy (never wildcard '*' with allow_credentials=True)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://portal.euroshield.eu", "http://localhost:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-ID", "X-Client-ID"],
)
app.add_middleware(ApiShieldSecurityMiddleware)


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", f"req-{uuid.uuid4()}")


def _error_json(request: Request, status_code: int, error_code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error_code": error_code,
            "message": message,
            "request_id": _request_id(request),
            "timestamp": utc_iso_now(),
        },
    )


@app.exception_handler(ApiAuthError)
async def handle_auth_error(request: Request, exc: ApiAuthError) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else {}
    return JSONResponse(
        status_code=exc.status_code,
        headers=headers,
        content={
            "error_code": exc.error_code,
            "message": exc.message,
            "request_id": _request_id(request),
            "timestamp": utc_iso_now(),
        },
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    first_msg = "Request payload failed contract validation."
    errors = exc.errors()
    if errors:
        loc = ".".join(str(part) for part in errors[0].get("loc", []) if part != "body")
        msg = str(errors[0].get("msg", "Invalid field"))
        first_msg = f"Validation error on '{loc}': {msg}" if loc else f"Validation error: {msg}"
    return _error_json(request, status.HTTP_422_UNPROCESSABLE_CONTENT, "VALIDATION_ERROR", first_msg)


@app.exception_handler(StarletteHTTPException)
async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code_map = {
        400: "BAD_REQUEST",
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "RESOURCE_NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        409: "CONFLICT",
        429: "RATE_LIMIT_EXCEEDED",
    }
    err_code = code_map.get(exc.status_code, f"HTTP_{exc.status_code}")
    return _error_json(request, exc.status_code, err_code, str(exc.detail))


@app.exception_handler(Exception)
async def handle_unexpected_exception(request: Request, _exc: Exception) -> JSONResponse:
    # Deliberately suppresses raw Python tracebacks to prevent OWASP API8 stack leakage
    return _error_json(
        request,
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "INTERNAL_GATEWAY_ERROR",
        "An unexpected error occurred while processing the request.",
    )


def _to_account_response(record: AccountRecord) -> AccountResponse:
    return AccountResponse(
        account_id=record.account_id,
        owner_user_id=record.owner_user_id,
        owner_name=record.owner_name,
        iban=record.iban,
        bic=record.bic,
        currency=record.currency,
        balance=record.balance,
        status=record.status,
        updated_at=record.updated_at,
    )


def _to_transfer_response(record: TransferRecord) -> TransferResponse:
    return TransferResponse(
        transfer_id=record.transfer_id,
        source_account_id=record.source_account_id,
        owner_user_id=record.owner_user_id,
        recipient_iban=record.recipient_iban,
        recipient_name=record.recipient_name,
        amount=record.amount,
        currency=record.currency,
        reference=record.reference,
        status=record.status,
        idempotency_key=record.idempotency_key,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def _enforce_account_ownership(user: UserRecord, account: AccountRecord, resource_label: str) -> None:
    settings = load_settings()
    if settings.simulate_bola_vuln:
        return
    if user.role != "admin" and account.owner_user_id != user.user_id:
        STORE.record_audit(
            actor_user_id=user.user_id,
            action="BOLA_ACCESS_ATTEMPT",
            resource_id=resource_label,
            outcome="DENIED",
        )
        raise ApiAuthError(
            403,
            "FORBIDDEN_BOLA",
            "Access denied: you do not own the requested ledger resource.",
        )


def _enforce_transfer_ownership(user: UserRecord, transfer: TransferRecord) -> None:
    settings = load_settings()
    if settings.simulate_bola_vuln:
        return
    if user.role != "admin" and transfer.owner_user_id != user.user_id:
        STORE.record_audit(
            actor_user_id=user.user_id,
            action="BOLA_TRANSFER_ACCESS_ATTEMPT",
            resource_id=transfer.transfer_id,
            outcome="DENIED",
        )
        raise ApiAuthError(
            403,
            "FORBIDDEN_BOLA",
            "Access denied: you do not own the requested SEPA transfer.",
        )


@app.get("/health", response_model=HealthResponse, tags=["System & Observability"])
async def health_check() -> HealthResponse:
    """Liveness and readiness probe for Docker Compose, Jenkins, and GitHub Actions."""
    settings = load_settings()
    return HealthResponse(
        status="healthy",
        service=settings.service_name,
        version=settings.service_version,
        environment=settings.environment,
        uptime_seconds=round(time.monotonic() - PROCESS_START_MONOTONIC, 3),
        timestamp=utc_iso_now(),
    )


@app.get("/api/v1/meta", response_model=ServiceMetaResponse, tags=["System & Observability"])
async def service_metadata() -> ServiceMetaResponse:
    """Expose API contract metadata and active OWASP API Security Top 10 controls."""
    settings = load_settings()
    return ServiceMetaResponse(
        service=settings.service_name,
        version=settings.service_version,
        openapi_url="/openapi.json",
        security_controls=[
            "API1:2023-BOLA-Ownership-Enforcement",
            "API2:2023-HS256-JWT-Bearer-Auth",
            "API3:2023-Strict-Schema-MassAssignment-Protection",
            "API4:2023-Sliding-Window-Rate-Limiting",
            "API5:2023-RBAC-BFLA-Admin-Guard",
            "API8:2023-Hardened-Security-Headers-And-Zero-Stack-Leak",
        ],
        sla_targets={
            "p95_latency_ms": "< 500",
            "error_rate_pct": "< 1.0",
            "functional_pass_rate_pct": "100.0",
            "critical_high_security_findings": "0",
        },
    )


@app.post(
    "/api/v1/auth/token",
    response_model=TokenResponse,
    responses={401: {"model": ErrorDetailResponse}, 429: {"model": ErrorDetailResponse}},
    tags=["Authentication"],
)
async def issue_token(payload: TokenRequest) -> TokenResponse:
    """Authenticate SEPA customer or compliance auditor and issue a signed JWT Bearer token."""
    user = STORE.authenticate(payload.email, payload.password)
    if user is None:
        STORE.record_audit(
            actor_user_id=payload.email,
            action="AUTH_TOKEN_FAILURE",
            resource_id="/api/v1/auth/token",
            outcome="DENIED",
        )
        raise ApiAuthError(401, "INVALID_CREDENTIALS", "Invalid email or password.")

    token, expires_in = create_access_token(user)
    STORE.record_audit(
        actor_user_id=user.user_id,
        action="AUTH_TOKEN_ISSUED",
        resource_id=user.user_id,
        outcome="SUCCESS",
    )
    return TokenResponse(
        access_token=token,
        token_type="Bearer",
        expires_in=expires_in,
        user_id=user.user_id,
        role=user.role,
    )


@app.get(
    "/api/v1/auth/me",
    response_model=UserProfileResponse,
    responses={401: {"model": ErrorDetailResponse}},
    tags=["Authentication"],
)
async def get_authenticated_profile(
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> UserProfileResponse:
    """Return profile of the currently authenticated JWT principal (never exposes password_hash)."""
    return UserProfileResponse(
        user_id=current_user.user_id,
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role,
        primary_account_id=current_user.primary_account_id,
    )


@app.get(
    "/api/v1/accounts",
    response_model=AccountListResponse,
    responses={401: {"model": ErrorDetailResponse}},
    tags=["SEPA Accounts"],
)
async def list_accounts(
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> AccountListResponse:
    """List SEPA accounts scoped strictly to the authenticated principal (or all for admin)."""
    records = STORE.list_accounts_for_user(current_user)
    items = [_to_account_response(r) for r in records]
    return AccountListResponse(count=len(items), accounts=items)


@app.get(
    "/api/v1/accounts/{account_id}",
    response_model=AccountResponse,
    responses={
        401: {"model": ErrorDetailResponse},
        403: {"model": ErrorDetailResponse},
        404: {"model": ErrorDetailResponse},
    },
    tags=["SEPA Accounts"],
)
async def get_account_detail(
    account_id: str,
    request: Request,
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> AccountResponse | JSONResponse:
    """Retrieve a single SEPA account with strict BOLA / IDOR ownership verification."""
    account = STORE.get_account(account_id)
    if account is None:
        return _error_json(request, 404, "ACCOUNT_NOT_FOUND", f"Account '{account_id}' was not found.")

    _enforce_account_ownership(current_user, account, account_id)
    return _to_account_response(account)


@app.post(
    "/api/v1/transfers",
    response_model=TransferResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"model": TransferResponse},
        401: {"model": ErrorDetailResponse},
        403: {"model": ErrorDetailResponse},
        404: {"model": ErrorDetailResponse},
        422: {"model": ErrorDetailResponse},
    },
    tags=["SEPA Transfers"],
)
async def create_sepa_transfer(
    payload: TransferCreateRequest,
    request: Request,
    response: Response,
    current_user: Annotated[UserRecord, Depends(get_current_user)],
    idempotency_key_header: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> TransferResponse | JSONResponse:
    """Initiate a SEPA EUR transfer with ownership checks, balance checks, and idempotency."""
    source_account = STORE.get_account(payload.source_account_id)
    if source_account is None:
        return _error_json(
            request,
            404,
            "ACCOUNT_NOT_FOUND",
            f"Source account '{payload.source_account_id}' does not exist.",
        )

    _enforce_account_ownership(current_user, source_account, payload.source_account_id)

    effective_idem_key = idempotency_key_header or payload.idempotency_key
    try:
        record, was_replay = STORE.create_transfer(
            user=current_user,
            source_account_id=payload.source_account_id,
            recipient_iban=payload.recipient_iban,
            recipient_name=payload.recipient_name,
            amount=payload.amount,
            currency=payload.currency,
            reference=payload.reference,
            idempotency_key=effective_idem_key,
        )
    except ValueError as exc:
        reason = str(exc)
        if reason == "INSUFFICIENT_FUNDS":
            return _error_json(
                request,
                422,
                "INSUFFICIENT_FUNDS",
                "Source SEPA account has insufficient EUR balance for this transfer.",
            )
        return _error_json(request, 422, reason, f"Transfer rejected: {reason}")

    if was_replay:
        response.status_code = status.HTTP_200_OK
        response.headers["X-Idempotent-Replay"] = "true"
    else:
        response.headers["X-Idempotent-Replay"] = "false"
        STORE.record_audit(
            actor_user_id=current_user.user_id,
            action="SEPA_TRANSFER_CREATED",
            resource_id=record.transfer_id,
            outcome="SUCCESS",
        )

    return _to_transfer_response(record)


@app.get(
    "/api/v1/transfers",
    response_model=TransferListResponse,
    responses={401: {"model": ErrorDetailResponse}},
    tags=["SEPA Transfers"],
)
async def list_sepa_transfers(
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> TransferListResponse:
    """List SEPA transfers belonging to the authenticated principal."""
    records = STORE.list_transfers_for_user(current_user)
    items = [_to_transfer_response(r) for r in records]
    return TransferListResponse(count=len(items), transfers=items)


@app.get(
    "/api/v1/transfers/{transfer_id}",
    response_model=TransferResponse,
    responses={
        401: {"model": ErrorDetailResponse},
        403: {"model": ErrorDetailResponse},
        404: {"model": ErrorDetailResponse},
    },
    tags=["SEPA Transfers"],
)
async def get_sepa_transfer(
    transfer_id: str,
    request: Request,
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> TransferResponse | JSONResponse:
    """Fetch a SEPA transfer receipt with strict BOLA ownership enforcement."""
    record = STORE.get_transfer(transfer_id)
    if record is None:
        return _error_json(
            request,
            404,
            "TRANSFER_NOT_FOUND",
            f"Transfer '{transfer_id}' was not found.",
        )
    _enforce_transfer_ownership(current_user, record)
    return _to_transfer_response(record)


@app.patch(
    "/api/v1/transfers/{transfer_id}/cancel",
    response_model=TransferResponse,
    responses={
        401: {"model": ErrorDetailResponse},
        403: {"model": ErrorDetailResponse},
        404: {"model": ErrorDetailResponse},
        409: {"model": ErrorDetailResponse},
    },
    tags=["SEPA Transfers"],
)
async def cancel_sepa_transfer(
    transfer_id: str,
    request: Request,
    current_user: Annotated[UserRecord, Depends(get_current_user)],
    payload: TransferCancelRequest | None = None,
) -> TransferResponse | JSONResponse:
    """Cancel a PENDING SEPA transfer and atomically refund the source EUR balance."""
    existing = STORE.get_transfer(transfer_id)
    if existing is None:
        return _error_json(
            request,
            404,
            "TRANSFER_NOT_FOUND",
            f"Transfer '{transfer_id}' was not found.",
        )
    _enforce_transfer_ownership(current_user, existing)

    cancel_reason = payload.reason if payload else "Customer requested SEPA recall"
    try:
        updated = STORE.cancel_transfer(transfer_id, cancel_reason)
    except ValueError as exc:
        return _error_json(
            request,
            409,
            "INVALID_TRANSFER_STATE",
            f"Transfer cannot be cancelled in its current state ({exc}).",
        )

    STORE.record_audit(
        actor_user_id=current_user.user_id,
        action="SEPA_TRANSFER_CANCELLED",
        resource_id=transfer_id,
        outcome="SUCCESS",
    )
    return _to_transfer_response(updated)


@app.delete(
    "/api/v1/transfers/{transfer_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorDetailResponse},
        403: {"model": ErrorDetailResponse},
        404: {"model": ErrorDetailResponse},
        409: {"model": ErrorDetailResponse},
    },
    tags=["SEPA Transfers"],
)
async def delete_sepa_transfer(
    transfer_id: str,
    request: Request,
    current_user: Annotated[UserRecord, Depends(get_current_user)],
) -> Response:
    """Purge a previously CANCELLED transfer record from active customer history."""
    existing = STORE.get_transfer(transfer_id)
    if existing is None:
        return _error_json(
            request,
            404,
            "TRANSFER_NOT_FOUND",
            f"Transfer '{transfer_id}' was not found.",
        )
    _enforce_transfer_ownership(current_user, existing)

    try:
        STORE.delete_cancelled_transfer(transfer_id)
    except ValueError:
        return _error_json(
            request,
            409,
            "TRANSFER_NOT_CANCELLED",
            "Only CANCELLED transfers may be deleted.",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get(
    "/api/v1/admin/audit-logs",
    response_model=AuditLogListResponse,
    responses={401: {"model": ErrorDetailResponse}, 403: {"model": ErrorDetailResponse}},
    tags=["Compliance & Administration"],
)
async def list_compliance_audit_logs(
    _admin_user: Annotated[UserRecord, Depends(require_admin)],
) -> AuditLogListResponse:
    """Compliance audit trail restricted strictly to admin principals (BFLA guard)."""
    records = STORE.list_audit_logs()
    events = [
        AuditLogEntry(
            event_id=r.event_id,
            actor_user_id=r.actor_user_id,
            action=r.action,
            resource_id=r.resource_id,
            outcome=r.outcome,
            timestamp=r.timestamp,
        )
        for r in records
    ]
    return AuditLogListResponse(count=len(events), events=events)


@app.get(
    "/api/v1/security/rate-check",
    tags=["Security & Chaos Probes"],
)
async def security_rate_limit_probe() -> dict[str, str]:
    """Dedicated low-burst probe endpoint (5 req/min per X-Client-ID) for OWASP API4 testing."""
    return {
        "status": "ok",
        "policy": "5 requests per 60s window per client",
        "timestamp": utc_iso_now(),
    }


@app.post(
    "/api/v1/test/reset",
    tags=["Security & Chaos Probes"],
)
async def reset_sandbox_state() -> dict[str, str]:
    """Deterministically reset seeded accounts, transfers, and rate-limit buckets for CI runs."""
    STORE.reset()
    RATE_LIMITER.reset()
    return {
        "status": "reset_complete",
        "timestamp": utc_iso_now(),
    }
