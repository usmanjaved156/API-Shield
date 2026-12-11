"""Security headers, HTTP method hardening, and sliding-window rate-limiting middleware."""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections import deque

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.config import load_settings
from app.store import utc_iso_now

DISALLOWED_GLOBAL_METHODS = {"TRACE", "TRACK", "CONNECT"}


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding-window rate limiter (60-second window)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, bucket_key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int, int]:
        """Return (allowed, remaining, reset_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets.setdefault(bucket_key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                reset_in = max(1, int(window_seconds - (now - q[0])))
                return False, 0, reset_in
            q.append(now)
            remaining = max(0, limit - len(q))
            reset_in = max(1, int(window_seconds - (now - q[0])))
            return True, remaining, reset_in


RATE_LIMITER = SlidingWindowLimiter()


def _resolve_client_key(request: Request) -> str:
    explicit_client = request.headers.get("X-Client-ID")
    if explicit_client:
        return explicit_client.strip()[:64]
    client_host = request.client.host if request.client else "local"
    return client_host


class ApiShieldSecurityMiddleware(BaseHTTPMiddleware):
    """Unified DevSecOps middleware for OWASP headers, method filtering, and rate limits."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = load_settings()
        request_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4()}"
        request.state.request_id = request_id

        # Optional latency simulation toggle for verifying JMeter SLA gate failure
        if settings.simulate_latency_ms > 0:
            await asyncio.sleep(settings.simulate_latency_ms / 1000.0)

        # 1. Block dangerous HTTP verbs globally (Cross-Site Tracing / method tampering)
        if request.method.upper() in DISALLOWED_GLOBAL_METHODS:
            response: Response = JSONResponse(
                status_code=405,
                content={
                    "error_code": "METHOD_NOT_ALLOWED",
                    "message": f"HTTP method '{request.method}' is disabled by security policy.",
                    "request_id": request_id,
                    "timestamp": utc_iso_now(),
                },
                headers={"Allow": "GET, POST, PATCH, DELETE, OPTIONS"},
            )
            return self._apply_security_headers(
                request,
                response,
                request_id,
                settings.simulate_missing_headers,
            )

        # 2. Enforce tiered sliding-window rate limits (OWASP API4:2023)
        path = request.url.path
        client_key = _resolve_client_key(request)
        if path == "/api/v1/security/rate-check":
            limit = settings.probe_rate_limit_per_minute
            bucket = f"probe:{client_key}"
        else:
            limit = settings.global_rate_limit_per_minute
            bucket = f"global:{client_key}"

        if path != "/api/v1/test/reset":
            allowed, remaining, reset_seconds = RATE_LIMITER.check(bucket, limit)
            if not allowed:
                rate_resp = JSONResponse(
                    status_code=429,
                    content={
                        "error_code": "RATE_LIMIT_EXCEEDED",
                        "message": "Too many requests in the current 60-second window.",
                        "request_id": request_id,
                        "timestamp": utc_iso_now(),
                    },
                    headers={
                        "Retry-After": str(reset_seconds),
                        "X-RateLimit-Limit": str(limit),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(reset_seconds),
                    },
                )
                return self._apply_security_headers(
                    request,
                    rate_resp,
                    request_id,
                    settings.simulate_missing_headers,
                )
        else:
            remaining, reset_seconds = limit, 60

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset_seconds)

        # Brute-force protection on repeated failed login attempts (401 on /api/v1/auth/token)
        if path == "/api/v1/auth/token" and response.status_code == 401:
            bf_allowed, _, bf_reset = RATE_LIMITER.check(
                f"auth_fail:{client_key}",
                settings.auth_failure_rate_limit_per_minute,
            )
            if not bf_allowed:
                brute_resp = JSONResponse(
                    status_code=429,
                    content={
                        "error_code": "AUTH_RATE_LIMIT_EXCEEDED",
                        "message": "Too many failed authentication attempts. Try again later.",
                        "request_id": request_id,
                        "timestamp": utc_iso_now(),
                    },
                    headers={
                        "Retry-After": str(bf_reset),
                        "X-RateLimit-Limit": str(settings.auth_failure_rate_limit_per_minute),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(bf_reset),
                    },
                )
                return self._apply_security_headers(
                    request,
                    brute_resp,
                    request_id,
                    settings.simulate_missing_headers,
                )

        return self._apply_security_headers(
            request,
            response,
            request_id,
            settings.simulate_missing_headers,
        )

    @staticmethod
    def _apply_security_headers(
        request: Request,
        response: Response,
        request_id: str,
        simulate_missing_headers: bool,
    ) -> Response:
        response.headers["X-Request-ID"] = request_id
        if simulate_missing_headers:
            return response

        is_docs_route = request.url.path in {"/docs", "/redoc", "/openapi.json"}
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Server"] = "EuroShield-Gateway"

        if is_docs_route:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self' https://cdn.jsdelivr.net https://fastapi.tiangolo.com; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "frame-ancestors 'none'"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            )
        return response
