"""Unit & integration verification suite for EuroShield SEPA Core Ledger Demo API."""

from __future__ import annotations

import pytest
from app.main import app
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def reset_api_state(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("SIMULATE_MISSING_HEADERS", "false")
    monkeypatch.setenv("SIMULATE_BOLA_VULN", "false")
    monkeypatch.setenv("SIMULATE_LATENCY_MS", "0")
    client = TestClient(app)
    resp = client.post("/api/v1/test/reset")
    assert resp.status_code == 200
    return client


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/token", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "Bearer"
    return str(body["access_token"])


def test_health_and_owasp_security_headers() -> None:
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "max-age=63072000" in resp.headers["Strict-Transport-Security"]
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["Cache-Control"] == "no-store, max-age=0"
    assert "X-RateLimit-Limit" in resp.headers


def test_jwt_authentication_and_negative_cases() -> None:
    client = TestClient(app)
    token = _login(client, "customer.alice@euroshield.eu", "EuroShield!Alice2026")

    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    profile = me_resp.json()
    assert profile["user_id"] == "USR-1001"
    assert "password_hash" not in profile

    # Invalid password -> 401
    bad_pw = client.post(
        "/api/v1/auth/token",
        json={"email": "customer.alice@euroshield.eu", "password": "WrongPassword99!"},
    )
    assert bad_pw.status_code == 401
    assert bad_pw.json()["error_code"] == "INVALID_CREDENTIALS"

    # Missing header -> 401
    no_auth = client.get("/api/v1/accounts")
    assert no_auth.status_code == 401

    # Tampered JWT -> 401
    tampered = client.get("/api/v1/accounts", headers={"Authorization": f"Bearer {token}tampered"})
    assert tampered.status_code == 401
    assert tampered.json()["error_code"] == "INVALID_TOKEN"


def test_sepa_transfer_crud_idempotency_and_balance_reconciliation() -> None:
    client = TestClient(app)
    alice_token = _login(client, "customer.alice@euroshield.eu", "EuroShield!Alice2026")
    headers = {"Authorization": f"Bearer {alice_token}"}

    before_balance = client.get("/api/v1/accounts/ACC-DE-1001", headers=headers).json()["balance"]

    create_payload = {
        "source_account_id": "ACC-DE-1001",
        "recipient_iban": "DE44500105175407324931",
        "recipient_name": "Bob Becker GmbH",
        "amount": 250.75,
        "currency": "EUR",
        "reference": "Invoice #2026-991",
        "idempotency_key": "idem-key-2026-991",
    }
    created = client.post("/api/v1/transfers", json=create_payload, headers=headers)
    assert created.status_code == 201
    assert created.headers["X-Idempotent-Replay"] == "false"
    transfer_id = created.json()["transfer_id"]

    # Idempotent replay returns 200 without double-debiting
    replay = client.post("/api/v1/transfers", json=create_payload, headers=headers)
    assert replay.status_code == 200
    assert replay.headers["X-Idempotent-Replay"] == "true"
    assert replay.json()["transfer_id"] == transfer_id

    mid_balance = client.get("/api/v1/accounts/ACC-DE-1001", headers=headers).json()["balance"]
    assert round(before_balance - mid_balance, 2) == 250.75

    # Cancel transfer refunds balance
    cancelled = client.patch(
        f"/api/v1/transfers/{transfer_id}/cancel",
        json={"reason": "Duplicate invoice cancellation"},
        headers=headers,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"

    after_balance = client.get("/api/v1/accounts/ACC-DE-1001", headers=headers).json()["balance"]
    assert after_balance == before_balance

    # Delete cancelled transfer -> 204, subsequent GET -> 404
    deleted = client.delete(f"/api/v1/transfers/{transfer_id}", headers=headers)
    assert deleted.status_code == 204
    missing = client.get(f"/api/v1/transfers/{transfer_id}", headers=headers)
    assert missing.status_code == 404


def test_owasp_bola_bfla_method_tampering_and_rate_limiting() -> None:
    client = TestClient(app)
    alice_token = _login(client, "customer.alice@euroshield.eu", "EuroShield!Alice2026")
    admin_token = _login(client, "auditor.admin@euroshield.eu", "EuroShield!Admin2026")

    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # API1 BOLA: Alice attempting to access Bob's account ACC-DE-1002 & transfer TRF-SEED-0002
    bola_acc = client.get("/api/v1/accounts/ACC-DE-1002", headers=alice_headers)
    assert bola_acc.status_code == 403
    assert bola_acc.json()["error_code"] == "FORBIDDEN_BOLA"

    bola_trf = client.get("/api/v1/transfers/TRF-SEED-0002", headers=alice_headers)
    assert bola_trf.status_code == 403

    # API5 BFLA: Alice attempting admin audit logs -> 403; Admin -> 200
    bfla_denied = client.get("/api/v1/admin/audit-logs", headers=alice_headers)
    assert bfla_denied.status_code == 403
    assert bfla_denied.json()["error_code"] == "FORBIDDEN_BFLA"

    admin_ok = client.get("/api/v1/admin/audit-logs", headers=admin_headers)
    assert admin_ok.status_code == 200
    assert admin_ok.json()["count"] >= 1

    # API3 Mass Assignment / extra fields rejected with 422
    mass_assign = client.post(
        "/api/v1/transfers",
        headers=alice_headers,
        json={
            "source_account_id": "ACC-DE-1001",
            "recipient_iban": "DE44500105175407324931",
            "recipient_name": "Bob Becker",
            "amount": 10.0,
            "status": "SETTLED",
        },
    )
    assert mass_assign.status_code == 422

    # HTTP Method Tampering: TRACE -> 405
    trace_resp = client.request("TRACE", "/health")
    assert trace_resp.status_code == 405

    # API4 Rate Limiting: 6th burst request on /api/v1/security/rate-check -> 429
    probe_headers = {"X-Client-ID": "pytest-rate-probe"}
    statuses = [
        client.get("/api/v1/security/rate-check", headers=probe_headers).status_code
        for _ in range(7)
    ]
    assert statuses[:5] == [200, 200, 200, 200, 200]
    assert 429 in statuses[5:]
