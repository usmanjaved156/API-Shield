"""OWASP API Security Top 10 (2023) Automated Sanity Scanner."""

from __future__ import annotations

import argparse
import base64
import html
import json
import os
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.api_server_helper import ensure_demo_api_running

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = REPO_ROOT / "reports" / "security"
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

LEAK_SIGNATURES = (
    "traceback (most recent call last)",
    "sqlalchemy.exc",
    "psycopg2",
    "sqlite3.operationalerror",
    'file "/',
    "syntaxerror:",
    "internal server error: traceback",
)


@dataclass
class SecurityCheckResult:
    check_id: str
    owasp_id: str
    name: str
    severity: Severity
    passed: bool
    endpoint: str
    expected: str
    observed: str
    remediation: str


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _forge_alg_none_jwt() -> str:
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(
        json.dumps(
            {
                "sub": "USR-9000",
                "role": "admin",
                "iss": "euroshield-sepa-api",
                "iat": 1765460000,
                "exp": 1999999999,
            }
        ).encode("utf-8")
    )
    return f"{header}.{payload}."


class OwaspApiScanner:
    """Executes 12 deterministic OWASP API Security Top 10 checks against the target API."""

    def __init__(self, base_url: str, timeout: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.results: list[SecurityCheckResult] = []

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _authenticate(self, email: str, password: str) -> str:
        resp = self.session.post(
            self._url("/api/v1/auth/token"),
            json={"email": email, "password": password},
            headers={"X-Client-ID": f"sec-auth-{uuid.uuid4().hex[:8]}"},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return str(resp.json()["access_token"])

    def run_all(self) -> dict[str, object]:
        self.session.post(self._url("/api/v1/test/reset"), timeout=self.timeout)
        alice_token = self._authenticate("customer.alice@euroshield.eu", "EuroShield!Alice2026")
        alice_hdr = {
            "Authorization": f"Bearer {alice_token}",
            "X-Client-ID": "sec-alice-main",
        }

        self._check_01_bola_account(alice_hdr)
        self._check_02_bola_transfer_and_source_spoof(alice_hdr)
        self._check_03_unauthenticated_endpoints()
        self._check_04_jwt_alg_none_and_tampering(alice_token)
        self._check_05_excessive_data_exposure(alice_hdr)
        self._check_06_mass_assignment(alice_hdr)
        self._check_07_rate_limiting_probe()
        self._check_08_auth_bruteforce_rate_limit()
        self._check_09_bfla_admin_endpoint(alice_hdr)
        self._check_10_security_headers()
        self._check_11_method_tampering_and_cors()
        self._check_12_sqli_xss_error_leakage(alice_hdr)

        passed = sum(1 for r in self.results if r.passed)
        failed = len(self.results) - passed
        by_sev: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for r in self.results:
            if not r.passed:
                by_sev[r.severity] = by_sev.get(r.severity, 0) + 1

        return {
            "scanner": "API Shield OWASP API Security Top 10 Auditor",
            "target_base_url": self.base_url,
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "total_checks": len(self.results),
                "passed_checks": passed,
                "failed_checks": failed,
                "pass_rate_pct": round((passed / len(self.results)) * 100.0, 2),
                "findings_by_severity": by_sev,
            },
            "checks": [asdict(r) for r in self.results],
        }

    def _check_01_bola_account(self, alice_hdr: dict[str, str]) -> None:
        resp = self.session.get(
            self._url("/api/v1/accounts/ACC-DE-1002"),
            headers=alice_hdr,
            timeout=self.timeout,
        )
        ok = resp.status_code == 403
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-01",
                owasp_id="API1:2023",
                name="BOLA Cross-Tenant SEPA Account IDOR Protection",
                severity="CRITICAL",
                passed=ok,
                endpoint="GET /api/v1/accounts/ACC-DE-1002",
                expected="HTTP 403 FORBIDDEN_BOLA for non-owner principal",
                observed=f"HTTP {resp.status_code}",
                remediation="Verify account.owner_user_id matches JWT sub claim on object fetch.",
            )
        )

    def _check_02_bola_transfer_and_source_spoof(self, alice_hdr: dict[str, str]) -> None:
        get_trf = self.session.get(
            self._url("/api/v1/transfers/TRF-SEED-0002"),
            headers=alice_hdr,
            timeout=self.timeout,
        )
        post_spoof = self.session.post(
            self._url("/api/v1/transfers"),
            headers=alice_hdr,
            json={
                "source_account_id": "ACC-DE-1002",
                "recipient_iban": "DE89370400440532013000",
                "recipient_name": "Unauthorized Drain",
                "amount": 50.0,
                "currency": "EUR",
            },
            timeout=self.timeout,
        )
        ok = get_trf.status_code == 403 and post_spoof.status_code == 403
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-02",
                owasp_id="API1:2023",
                name="BOLA Cross-Tenant Transfer Receipt & Debit Spoof Block",
                severity="CRITICAL",
                passed=ok,
                endpoint="GET/POST /api/v1/transfers",
                expected="HTTP 403 on foreign transfer read and foreign source_account_id debit",
                observed=f"GET={get_trf.status_code}, POST={post_spoof.status_code}",
                remediation="Enforce strict ownership check on transfer records and source accounts.",
            )
        )

    def _check_03_unauthenticated_endpoints(self) -> None:
        paths = ["/api/v1/auth/me", "/api/v1/accounts", "/api/v1/transfers"]
        statuses = [
            self.session.get(self._url(p), timeout=self.timeout).status_code for p in paths
        ]
        ok = all(code == 401 for code in statuses)
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-03",
                owasp_id="API2:2023",
                name="Broken Authentication — Unauthenticated Access Rejection",
                severity="CRITICAL",
                passed=ok,
                endpoint="GET /api/v1/{auth/me,accounts,transfers}",
                expected="HTTP 401 Unauthorized across all protected ledger endpoints",
                observed=f"Statuses={statuses}",
                remediation="Require RFC 6750 Bearer JWT authentication dependency on protected routes.",
            )
        )

    def _check_04_jwt_alg_none_and_tampering(self, valid_token: str) -> None:
        forged_none = _forge_alg_none_jwt()
        r_none = self.session.get(
            self._url("/api/v1/admin/audit-logs"),
            headers={"Authorization": f"Bearer {forged_none}"},
            timeout=self.timeout,
        )
        r_tampered = self.session.get(
            self._url("/api/v1/accounts"),
            headers={"Authorization": f"Bearer {valid_token[:-4]}XXXX"},
            timeout=self.timeout,
        )
        ok = r_none.status_code == 401 and r_tampered.status_code == 401
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-04",
                owasp_id="API2:2023",
                name="JWT 'alg: none' Forgery & Signature Tampering Rejection",
                severity="CRITICAL",
                passed=ok,
                endpoint="GET /api/v1/admin/audit-logs",
                expected="HTTP 401 on unsigned alg:none token and signature-corrupted JWT",
                observed=f"alg_none={r_none.status_code}, tampered={r_tampered.status_code}",
                remediation="Pin explicit JWT algorithm whitelist (['HS256']) and verify signatures.",
            )
        )

    def _check_05_excessive_data_exposure(self, alice_hdr: dict[str, str]) -> None:
        me_body = self.session.get(
            self._url("/api/v1/auth/me"),
            headers=alice_hdr,
            timeout=self.timeout,
        ).text.lower()
        acc_body = self.session.get(
            self._url("/api/v1/accounts"),
            headers=alice_hdr,
            timeout=self.timeout,
        ).text.lower()
        forbidden_keys = ("password_hash", '"password"', "jwt_secret", "private_key", "salt")
        leaked = [k for k in forbidden_keys if k in me_body or k in acc_body]
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-05",
                owasp_id="API3:2023",
                name="Broken Property Auth — Zero Sensitive Credential Exposure",
                severity="HIGH",
                passed=len(leaked) == 0,
                endpoint="GET /api/v1/auth/me & /api/v1/accounts",
                expected="Zero password hashes, salts, or signing secrets in JSON responses",
                observed="Clean DTOs" if not leaked else f"Leaked fields: {leaked}",
                remediation="Map internal persistence records through explicit response DTO schemas.",
            )
        )

    def _check_06_mass_assignment(self, alice_hdr: dict[str, str]) -> None:
        r_trf = self.session.post(
            self._url("/api/v1/transfers"),
            headers=alice_hdr,
            json={
                "source_account_id": "ACC-DE-1001",
                "recipient_iban": "DE44500105175407324931",
                "recipient_name": "Mass Assign Probe",
                "amount": 10.0,
                "currency": "EUR",
                "status": "SETTLED",
                "owner_user_id": "USR-9000",
            },
            timeout=self.timeout,
        )
        r_auth = self.session.post(
            self._url("/api/v1/auth/token"),
            headers={"X-Client-ID": "sec-mass-assign"},
            json={
                "email": "customer.alice@euroshield.eu",
                "password": "EuroShield!Alice2026",
                "role": "admin",
            },
            timeout=self.timeout,
        )
        ok = r_trf.status_code == 422 and r_auth.status_code == 422
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-06",
                owasp_id="API3:2023",
                name="Mass Assignment & Privilege Property Injection Rejection",
                severity="HIGH",
                passed=ok,
                endpoint="POST /api/v1/transfers & /api/v1/auth/token",
                expected="HTTP 422 when injecting unauthorized 'role' or 'status' fields",
                observed=f"transfer={r_trf.status_code}, auth={r_auth.status_code}",
                remediation="Configure Pydantic models with extra='forbid' on all write contracts.",
            )
        )

    def _check_07_rate_limiting_probe(self) -> None:
        client_id = f"sec-rate-{uuid.uuid4().hex[:8]}"
        responses = [
            self.session.get(
                self._url("/api/v1/security/rate-check"),
                headers={"X-Client-ID": client_id},
                timeout=self.timeout,
            )
            for _ in range(7)
        ]
        codes = [r.status_code for r in responses]
        throttled = next((r for r in responses if r.status_code == 429), None)
        has_headers = throttled is not None and "Retry-After" in throttled.headers
        ok = 429 in codes and has_headers
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-07",
                owasp_id="API4:2023",
                name="Unrestricted Resource Consumption — Burst Rate Limit (429)",
                severity="HIGH",
                passed=ok,
                endpoint="GET /api/v1/security/rate-check",
                expected="HTTP 429 Too Many Requests with Retry-After & X-RateLimit-* headers",
                observed=f"Codes={codes}, Retry-After={has_headers}",
                remediation="Enforce sliding-window rate limits with RFC 6585 429 + Retry-After.",
            )
        )

    def _check_08_auth_bruteforce_rate_limit(self) -> None:
        client_id = f"sec-bf-{uuid.uuid4().hex[:8]}"
        codes: list[int] = []
        for _ in range(10):
            resp = self.session.post(
                self._url("/api/v1/auth/token"),
                headers={"X-Client-ID": client_id},
                json={"email": "customer.alice@euroshield.eu", "password": "BadPassword!123"},
                timeout=self.timeout,
            )
            codes.append(resp.status_code)
        ok = codes[0] == 401 and 429 in codes
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-08",
                owasp_id="API4:2023",
                name="Credential Stuffing / Brute-Force Login Throttling",
                severity="HIGH",
                passed=ok,
                endpoint="POST /api/v1/auth/token",
                expected="Initial 401 transitioning to HTTP 429 lockout on repeated failures",
                observed=f"Observed sequence: {codes}",
                remediation="Apply strict per-client failed login rate limits on token endpoints.",
            )
        )

    def _check_09_bfla_admin_endpoint(self, alice_hdr: dict[str, str]) -> None:
        resp = self.session.get(
            self._url("/api/v1/admin/audit-logs"),
            headers=alice_hdr,
            timeout=self.timeout,
        )
        ok = resp.status_code == 403
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-09",
                owasp_id="API5:2023",
                name="BFLA — Customer Blocked from Compliance Admin Endpoint",
                severity="CRITICAL",
                passed=ok,
                endpoint="GET /api/v1/admin/audit-logs",
                expected="HTTP 403 FORBIDDEN_BFLA for non-admin role",
                observed=f"HTTP {resp.status_code}",
                remediation="Enforce RBAC role=='admin' guard on administrative functions.",
            )
        )

    def _check_10_security_headers(self) -> None:
        resp = self.session.get(self._url("/health"), timeout=self.timeout)
        hdrs = resp.headers
        missing: list[str] = []
        if "max-age=" not in hdrs.get("Strict-Transport-Security", ""):
            missing.append("Strict-Transport-Security")
        if hdrs.get("X-Content-Type-Options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        if hdrs.get("X-Frame-Options", "").upper() not in {"DENY", "SAMEORIGIN"}:
            missing.append("X-Frame-Options")
        if "frame-ancestors" not in hdrs.get("Content-Security-Policy", ""):
            missing.append("Content-Security-Policy")
        if "no-store" not in hdrs.get("Cache-Control", ""):
            missing.append("Cache-Control: no-store")
        if not hdrs.get("Referrer-Policy"):
            missing.append("Referrer-Policy")
        server_banner = hdrs.get("Server", "")
        if "uvicorn" in server_banner.lower() or "python" in server_banner.lower():
            missing.append(f"Server version banner leaked ({server_banner})")

        self.results.append(
            SecurityCheckResult(
                check_id="SEC-10",
                owasp_id="API8:2023",
                name="Security Misconfiguration — Mandatory OWASP HTTP Headers",
                severity="HIGH",
                passed=len(missing) == 0,
                endpoint="GET /health",
                expected="HSTS, nosniff, X-Frame-Options, CSP, Cache-Control: no-store, masked Server",
                observed="All mandatory headers verified" if not missing else f"Issues: {missing}",
                remediation="Inject hardened security headers and mask server version banners.",
            )
        )

    def _check_11_method_tampering_and_cors(self) -> None:
        r_trace = self.session.request("TRACE", self._url("/health"), timeout=self.timeout)
        r_put_auth = self.session.put(self._url("/api/v1/auth/token"), timeout=self.timeout)
        r_cors = self.session.options(
            self._url("/api/v1/accounts"),
            headers={
                "Origin": "https://malicious-phishing.example",
                "Access-Control-Request-Method": "GET",
            },
            timeout=self.timeout,
        )
        acao = r_cors.headers.get("Access-Control-Allow-Origin", "")
        cors_safe = acao not in {"*", "https://malicious-phishing.example"}
        ok = r_trace.status_code == 405 and r_put_auth.status_code == 405 and cors_safe
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-11",
                owasp_id="API8:2023",
                name="HTTP Method Tampering (TRACE/PUT 405) & Strict CORS Origin Policy",
                severity="MEDIUM",
                passed=ok,
                endpoint="TRACE /health, PUT /api/v1/auth/token, OPTIONS /api/v1/accounts",
                expected="HTTP 405 on TRACE/unmapped verbs and untrusted CORS Origin not reflected",
                observed=f"TRACE={r_trace.status_code}, PUT={r_put_auth.status_code}, ACAO='{acao}'",
                remediation="Disable TRACE/TRACK verbs globally and restrict CORS allow_origins.",
            )
        )

    def _check_12_sqli_xss_error_leakage(self, alice_hdr: dict[str, str]) -> None:
        probes = [
            self.session.post(
                self._url("/api/v1/auth/token"),
                headers={"X-Client-ID": "sec-fuzz-1"},
                json={"email": "admin' OR 1=1 --@euroshield.eu", "password": "' OR '1'='1"},
                timeout=self.timeout,
            ),
            self.session.post(
                self._url("/api/v1/transfers"),
                headers=alice_hdr,
                json={
                    "source_account_id": "ACC-DE-1001",
                    "recipient_iban": "DE44500105175407324931",
                    "recipient_name": "<script>alert('xss')</script>",
                    "amount": 10.0,
                    "currency": "EUR",
                },
                timeout=self.timeout,
            ),
            self.session.post(
                self._url("/api/v1/auth/token"),
                headers={"Content-Type": "application/json", "X-Client-ID": "sec-fuzz-2"},
                data="{malformed_json_payload!!!",
                timeout=self.timeout,
            ),
        ]
        codes = [p.status_code for p in probes]
        no_5xx = all(c < 500 for c in codes)
        leaked_sig = any(
            sig in p.text.lower() for p in probes for sig in LEAK_SIGNATURES
        )
        ok = no_5xx and not leaked_sig and codes[1] == 422
        self.results.append(
            SecurityCheckResult(
                check_id="SEC-12",
                owasp_id="API8:2023",
                name="SQLi / XSS Payload Rejection & Zero Stack-Trace Leakage",
                severity="HIGH",
                passed=ok,
                endpoint="POST /api/v1/auth/token & /api/v1/transfers",
                expected="4xx structured JSON rejection with zero 5xx crashes or tracebacks",
                observed=f"Statuses={codes}, stack_leak={leaked_sig}",
                remediation="Sanitize untrusted inputs and use global sanitized exception handlers.",
            )
        )


def render_security_markdown(report: dict[str, object]) -> str:
    summary: dict[str, Any] = report["summary"]  # type: ignore[assignment]
    checks: list[dict[str, Any]] = report["checks"]  # type: ignore[assignment]
    sev = summary["findings_by_severity"]
    verdict = "PASSED" if summary["failed_checks"] == 0 else "FAILED"

    lines = [
        f"# OWASP API Security Top 10 Audit Summary — `{verdict}`",
        "",
        f"- **Target Base URL:** `{report['target_base_url']}`",
        f"- **Audited At (UTC):** `{report['timestamp']}`",
        f"- **Control Pass Rate:** `{summary['pass_rate_pct']}%` "
        f"(`{summary['passed_checks']}/{summary['total_checks']}`)",
        f"- **Open Findings:** `{sev['CRITICAL']} Critical`, `{sev['HIGH']} High`, "
        f"`{sev['MEDIUM']} Medium`, `{sev['LOW']} Low`",
        "",
        "## Control Verification Matrix",
        "",
        "| ID | OWASP Category | Control Check | Severity | Observed | Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in checks:
        status_str = "PASS" if item["passed"] else "FAIL"
        lines.append(
            f"| `{item['check_id']}` | `{item['owasp_id']}` | {item['name']} | "
            f"`{item['severity']}` | {item['observed']} | **{status_str}** |"
        )
    return "\n".join(lines) + "\n"


def render_security_html(report: dict[str, object]) -> str:
    summary: dict[str, Any] = report["summary"]  # type: ignore[assignment]
    checks: list[dict[str, Any]] = report["checks"]  # type: ignore[assignment]
    sev = summary["findings_by_severity"]
    all_ok = summary["failed_checks"] == 0
    badge_txt = "0 VULNERABILITIES — COMPLIANT" if all_ok else "SECURITY FINDINGS DETECTED"
    badge_col = "#10b981" if all_ok else "#ef4444"

    rows = ""
    for item in checks:
        pill = (
            "<span class='pill pass'>PASS</span>"
            if item["passed"]
            else "<span class='pill fail'>FAIL</span>"
        )
        rows += (
            f"<tr>"
            f"<td><code>{html.escape(item['check_id'])}</code></td>"
            f"<td><strong>{html.escape(item['owasp_id'])}</strong></td>"
            f"<td>{html.escape(item['name'])}<div class='ep'>{html.escape(item['endpoint'])}</div></td>"
            f"<td><span class='sev sev-{html.escape(item['severity'].lower())}'>"
            f"{html.escape(item['severity'])}</span></td>"
            f"<td>{html.escape(item['observed'])}</td>"
            f"<td>{pill}</td>"
            f"</tr>"
        )

    target_safe = html.escape(str(report["target_base_url"]))
    ts_safe = html.escape(str(report["timestamp"]))
    passed_c = summary["passed_checks"]
    total_c = summary["total_checks"]
    rate_c = summary["pass_rate_pct"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>API Shield — OWASP API Security Top 10 Audit</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Inter, sans-serif;
      background: #0b1120; color: #f1f5f9; padding: 30px; margin: 0;
    }}
    .wrap {{ max-width: 1200px; margin: 0 auto; }}
    .hdr {{
      display: flex; justify-content: space-between; align-items: center;
      background: #111827; border: 1px solid #1f2937; border-radius: 14px;
      padding: 22px 26px; margin-bottom: 20px;
    }}
    .hdr h1 {{ font-size: 1.45rem; margin: 0 0 4px 0; }}
    .hdr p {{ color: #94a3b8; margin: 0; font-size: 0.9rem; }}
    .badge {{
      padding: 9px 18px; border-radius: 999px; font-weight: 700; font-size: 0.88rem;
      color: {badge_col}; border: 1px solid {badge_col}; background: rgba(16,185,129,0.12);
    }}
    .kpis {{
      display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px;
    }}
    .kpi {{
      background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px;
    }}
    .kpi .lbl {{ color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; }}
    .kpi .val {{ font-size: 1.85rem; font-weight: 800; margin-top: 6px; }}
    .panel {{
      background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 20px 22px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ text-align: left; padding: 11px 10px; border-bottom: 1px solid #1f2937; }}
    th {{ color: #94a3b8; text-transform: uppercase; font-size: 0.76rem; }}
    code {{
      background: rgba(56,189,248,0.14); color: #38bdf8;
      padding: 2px 6px; border-radius: 5px;
    }}
    .ep {{ color: #64748b; font-size: 0.78rem; margin-top: 2px; }}
    .pill {{ padding: 3px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
    .pass {{ background: rgba(16,185,129,0.15); color: #34d399; border: 1px solid #059669; }}
    .fail {{ background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid #dc2626; }}
    .sev {{ font-size: 0.74rem; font-weight: 700; padding: 2px 8px; border-radius: 4px; }}
    .sev-critical {{ background: rgba(239,68,68,0.18); color: #fca5a5; }}
    .sev-high {{ background: rgba(249,115,22,0.18); color: #fdba74; }}
    .sev-medium {{ background: rgba(234,179,8,0.18); color: #fde047; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div>
        <h1>OWASP API Security Top 10 (2023) — Automated Sanity Report</h1>
        <p>Target: {target_safe} &bull; UTC: {ts_safe}</p>
      </div>
      <div class="badge">{badge_txt}</div>
    </div>
    <div class="kpis">
      <div class="kpi">
        <div class="lbl">Controls Verified</div>
        <div class="val">{passed_c} / {total_c}</div>
      </div>
      <div class="kpi">
        <div class="lbl">Pass Rate</div>
        <div class="val">{rate_c}%</div>
      </div>
      <div class="kpi">
        <div class="lbl">Critical Findings</div>
        <div class="val">{sev['CRITICAL']}</div>
      </div>
      <div class="kpi">
        <div class="lbl">High / Medium Findings</div>
        <div class="val">{sev['HIGH']} / {sev['MEDIUM']}</div>
      </div>
    </div>
    <div class="panel">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>OWASP 2023</th>
            <th>Security Control &amp; Probe</th>
            <th>Severity</th>
            <th>Observed Telemetry</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


from typing import Any  # noqa: E402


def run_security_audit(
    base_url: str,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    allow_spawn: bool = True,
) -> int:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_out = output_dir / "security-results.json"
    md_out = output_dir / "security-summary.md"
    html_out = output_dir / "security-report.html"

    with ensure_demo_api_running(base_url, allow_spawn=allow_spawn):
        scanner = OwaspApiScanner(base_url=base_url)
        report = scanner.run_all()

    json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_text = render_security_markdown(report)
    md_out.write_text(md_text, encoding="utf-8")
    html_out.write_text(render_security_html(report), encoding="utf-8")

    print(md_text)
    print(f"[Security] JSON Report: {json_out}")
    print(f"[Security] Markdown   : {md_out}")
    print(f"[Security] HTML Report: {html_out}")

    summary: dict[str, Any] = report["summary"]  # type: ignore[assignment]
    return 0 if int(summary["failed_checks"]) == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run OWASP API Security Top 10 automated sanity checks."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("API_BASE_URL", "http://127.0.0.1:8000"),
        help="Target REST API base URL",
    )
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--skip-server-spawn", action="store_true")
    args = parser.parse_args()
    return run_security_audit(
        base_url=args.base_url,
        output_dir=Path(args.output_dir),
        allow_spawn=not args.skip_server_spawn,
    )


if __name__ == "__main__":
    raise SystemExit(main())
