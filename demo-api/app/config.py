"""Environment-driven configuration for the EuroShield SEPA Demo REST API."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for EuroShield Core Ledger API."""

    service_name: str = "EuroShield SEPA Core Ledger API"
    service_version: str = "1.0.0"
    environment: str = "ci-sandbox"
    jwt_secret_key: str = "euroshield-ci-deterministic-hmac-sha256-secret-key-2026"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 30
    global_rate_limit_per_minute: int = 1500
    probe_rate_limit_per_minute: int = 5
    auth_failure_rate_limit_per_minute: int = 8
    simulate_missing_headers: bool = False
    simulate_bola_vuln: bool = False
    simulate_latency_ms: int = 0


def load_settings() -> Settings:
    """Load settings dynamically from environment variables."""
    return Settings(
        jwt_secret_key=os.getenv(
            "JWT_SECRET_KEY",
            "euroshield-ci-deterministic-hmac-sha256-secret-key-2026",
        ),
        jwt_expire_minutes=_env_int("JWT_EXPIRE_MINUTES", 30),
        global_rate_limit_per_minute=_env_int("GLOBAL_RATE_LIMIT_PER_MINUTE", 1500),
        probe_rate_limit_per_minute=_env_int("PROBE_RATE_LIMIT_PER_MINUTE", 5),
        auth_failure_rate_limit_per_minute=_env_int("AUTH_FAILURE_RATE_LIMIT_PER_MINUTE", 8),
        simulate_missing_headers=_env_bool("SIMULATE_MISSING_HEADERS", False),
        simulate_bola_vuln=_env_bool("SIMULATE_BOLA_VULN", False),
        simulate_latency_ms=max(0, _env_int("SIMULATE_LATENCY_MS", 0)),
    )
