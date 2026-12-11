"""Unit tests verifying Quality Gate SLA pass and breach exit behavior."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.evaluate_sla import evaluate_quality_gate, write_gate_artifacts


def _write_sample_jtl(path: Path, *, samples: int = 80, elapsed_ms: int = 22, errors: int = 0) -> None:
    lines = ["timeStamp,elapsed,label,responseCode,responseMessage,threadName,dataType,success"]
    base_ts = 1765460000000
    for idx in range(samples):
        ok = "false" if idx < errors else "true"
        code = "500" if idx < errors else "200"
        ts = base_ts + idx * 15
        lines.append(f"{ts},{elapsed_ms},01_GET_Health_Readiness,{code},OK,VU-1,text,{ok}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_sample_newman(path: Path, *, failed_assertions: int = 0) -> None:
    payload = {
        "run": {
            "stats": {
                "requests": {"total": 22, "failed": 0},
                "assertions": {"total": 31, "failed": failed_assertions},
            },
            "timings": {"responseAverage": 9.4},
            "failures": (
                [{"source": {"name": "01.2 Health"}, "error": {"test": "Status is 200"}}]
                if failed_assertions
                else []
            ),
        }
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_sample_security(path: Path, *, high_findings: int = 0) -> None:
    passed = 12 - high_findings
    payload = {
        "summary": {
            "total_checks": 12,
            "passed_checks": passed,
            "failed_checks": high_findings,
            "findings_by_severity": {
                "CRITICAL": 0,
                "HIGH": high_findings,
                "MEDIUM": 0,
                "LOW": 0,
            },
        },
        "checks": [
            {
                "owasp_id": "API1:2023",
                "name": "BOLA Cross-Account Probe",
                "severity": "HIGH",
                "passed": high_findings == 0,
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_quality_gate_passes_when_all_three_layers_meet_slas(tmp_path: Path) -> None:
    jtl = tmp_path / "results.jtl"
    newman = tmp_path / "newman.json"
    sec = tmp_path / "security.json"
    _write_sample_jtl(jtl, samples=100, elapsed_ms=18, errors=0)
    _write_sample_newman(newman, failed_assertions=0)
    _write_sample_security(sec, high_findings=0)

    verdict = evaluate_quality_gate(
        layers=["functional", "performance", "security"],
        newman_json=newman,
        jmeter_jtl=jtl,
        security_json=sec,
    )
    assert verdict.overall_passed is True
    assert verdict.total_breaches == 0

    md_path, json_path, html_path = write_gate_artifacts(verdict, output_dir=tmp_path / "out")
    assert md_path.exists()
    assert json_path.exists()
    assert html_path.exists()
    assert "QUALITY GATE PASSED" in html_path.read_text(encoding="utf-8")


def test_quality_gate_fails_on_p95_latency_or_error_rate_breach(tmp_path: Path) -> None:
    jtl_slow = tmp_path / "slow.jtl"
    _write_sample_jtl(jtl_slow, samples=80, elapsed_ms=620, errors=2)

    verdict = evaluate_quality_gate(
        layers=["performance"],
        jmeter_jtl=jtl_slow,
    )
    assert verdict.overall_passed is False
    assert any("p95 response time" in b for b in verdict.all_breaches)
    assert any("error rate" in b for b in verdict.all_breaches)


def test_quality_gate_fails_on_owasp_high_finding_or_newman_failure(tmp_path: Path) -> None:
    newman = tmp_path / "newman_fail.json"
    sec = tmp_path / "sec_fail.json"
    _write_sample_newman(newman, failed_assertions=1)
    _write_sample_security(sec, high_findings=1)

    verdict = evaluate_quality_gate(
        layers=["functional", "security"],
        newman_json=newman,
        security_json=sec,
    )
    assert verdict.overall_passed is False
    assert verdict.total_breaches >= 2
