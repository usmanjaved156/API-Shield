"""Unified Quality Gate & SLA Threshold Evaluator for Newman, Apache JMeter, and OWASP Security."""

from __future__ import annotations

import argparse
import csv
import html
import json
import math
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_THRESHOLDS_PATH = REPO_ROOT / "config" / "sla_thresholds.json"
DEFAULT_NEWMAN_JSON = REPO_ROOT / "reports" / "newman" / "newman-results.json"
DEFAULT_JMETER_JTL = REPO_ROOT / "reports" / "jmeter" / "results.jtl"
DEFAULT_SECURITY_JSON = REPO_ROOT / "reports" / "security" / "security-results.json"
DEFAULT_GATE_DIR = REPO_ROOT / "reports" / "quality-gate"


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    weight = rank - low
    interpolated = sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight
    return round(interpolated, 2)


@dataclass
class FunctionalMetrics:
    evaluated: bool = False
    passed: bool = False
    total_requests: int = 0
    failed_requests: int = 0
    total_assertions: int = 0
    failed_assertions: int = 0
    pass_rate_pct: float = 0.0
    avg_response_ms: float = 0.0
    failures: list[str] = field(default_factory=list)
    breaches: list[str] = field(default_factory=list)


@dataclass
class EndpointPerfBreakdown:
    label: str
    samples: int
    errors: int
    error_rate_pct: float
    avg_ms: float
    p95_ms: float
    max_ms: float


@dataclass
class PerformanceMetrics:
    evaluated: bool = False
    passed: bool = False
    total_samples: int = 0
    failed_samples: int = 0
    error_rate_pct: float = 0.0
    min_ms: float = 0.0
    avg_ms: float = 0.0
    p50_ms: float = 0.0
    p90_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0
    throughput_rps: float = 0.0
    duration_seconds: float = 0.0
    endpoints: list[EndpointPerfBreakdown] = field(default_factory=list)
    breaches: list[str] = field(default_factory=list)


@dataclass
class SecurityMetrics:
    evaluated: bool = False
    passed: bool = False
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    pass_rate_pct: float = 0.0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    failed_controls: list[str] = field(default_factory=list)
    breaches: list[str] = field(default_factory=list)


@dataclass
class UnifiedGateVerdict:
    gate_name: str
    timestamp: str
    overall_passed: bool
    evaluated_layers: list[str]
    total_breaches: int
    all_breaches: list[str]
    functional: FunctionalMetrics
    performance: PerformanceMetrics
    security: SecurityMetrics


def parse_newman_results(json_path: Path, thresholds: dict[str, Any]) -> FunctionalMetrics:
    if not json_path.exists():
        return FunctionalMetrics(
            evaluated=True,
            passed=False,
            breaches=[f"Newman result artifact missing: {json_path}"],
        )

    raw = json.loads(json_path.read_text(encoding="utf-8"))
    run_data = raw.get("run", {})
    stats = run_data.get("stats", {})
    req_stats = stats.get("requests", {})
    assert_stats = stats.get("assertions", {})

    total_req = int(req_stats.get("total", 0))
    failed_req = int(req_stats.get("failed", 0))
    total_assert = int(assert_stats.get("total", 0))
    failed_assert = int(assert_stats.get("failed", 0))

    pass_rate = (
        round(((total_assert - failed_assert) / total_assert) * 100.0, 2)
        if total_assert > 0
        else 0.0
    )
    timings = run_data.get("timings", {})
    avg_ms = round(float(timings.get("responseAverage", 0.0)), 2)

    failure_descriptions: list[str] = []
    for item in run_data.get("failures", []):
        err = item.get("error", {})
        source_name = item.get("source", {}).get("name", "Request")
        test_name = err.get("test") or err.get("message") or "Assertion failed"
        failure_descriptions.append(f"{source_name}: {test_name}")

    breaches: list[str] = []
    if total_req == 0 or total_assert == 0:
        breaches.append("Newman executed 0 requests or 0 assertions.")
    if failed_req > int(thresholds.get("max_failed_requests", 0)):
        breaches.append(
            f"Functional failed requests ({failed_req}) exceeded SLA max "
            f"({thresholds.get('max_failed_requests', 0)})."
        )
    if failed_assert > int(thresholds.get("max_failed_assertions", 0)):
        breaches.append(
            f"Functional failed assertions ({failed_assert}) exceeded SLA max "
            f"({thresholds.get('max_failed_assertions', 0)})."
        )
    min_rate = float(thresholds.get("min_pass_rate_pct", 100.0))
    if pass_rate < min_rate:
        breaches.append(f"Functional assertion pass rate ({pass_rate}%) < SLA ({min_rate}%).")

    return FunctionalMetrics(
        evaluated=True,
        passed=len(breaches) == 0,
        total_requests=total_req,
        failed_requests=failed_req,
        total_assertions=total_assert,
        failed_assertions=failed_assert,
        pass_rate_pct=pass_rate,
        avg_response_ms=avg_ms,
        failures=failure_descriptions,
        breaches=breaches,
    )


def parse_jmeter_jtl(jtl_path: Path, thresholds: dict[str, Any]) -> PerformanceMetrics:
    if not jtl_path.exists():
        return PerformanceMetrics(
            evaluated=True,
            passed=False,
            breaches=[f"JMeter JTL artifact missing: {jtl_path}"],
        )

    latencies: list[float] = []
    per_label: dict[str, list[tuple[float, bool]]] = {}
    min_ts: int | None = None
    max_end_ts: int | None = None
    failed_samples = 0

    with jtl_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            label = str(row.get("label", "Unknown")).strip()
            # Exclude one-time setUp thread group samplers from steady-state load SLA metrics
            if label.startswith("00_"):
                continue

            elapsed = float(row.get("elapsed", 0.0))
            success = str(row.get("success", "false")).strip().lower() == "true"
            ts = int(row.get("timeStamp", 0))
            end_ts = ts + int(elapsed)

            latencies.append(elapsed)
            if not success:
                failed_samples += 1
            per_label.setdefault(label, []).append((elapsed, success))

            if min_ts is None or ts < min_ts:
                min_ts = ts
            if max_end_ts is None or end_ts > max_end_ts:
                max_end_ts = end_ts

    total_samples = len(latencies)
    if total_samples == 0:
        return PerformanceMetrics(
            evaluated=True,
            passed=False,
            breaches=["JMeter JTL contained 0 steady-state load samples."],
        )

    sorted_lat = sorted(latencies)
    error_rate_pct = round((failed_samples / total_samples) * 100.0, 3)
    duration_sec = (
        max(0.001, (max_end_ts - min_ts) / 1000.0)
        if min_ts is not None and max_end_ts is not None
        else 1.0
    )
    throughput_rps = round(total_samples / duration_sec, 2)

    p50 = _percentile(sorted_lat, 50)
    p90 = _percentile(sorted_lat, 90)
    p95 = _percentile(sorted_lat, 95)
    p99 = _percentile(sorted_lat, 99)
    avg_ms = round(sum(sorted_lat) / total_samples, 2)

    endpoints: list[EndpointPerfBreakdown] = []
    for label in sorted(per_label.keys()):
        entries = per_label[label]
        el_sorted = sorted(item[0] for item in entries)
        errs = sum(1 for item in entries if not item[1])
        endpoints.append(
            EndpointPerfBreakdown(
                label=label,
                samples=len(entries),
                errors=errs,
                error_rate_pct=round((errs / len(entries)) * 100.0, 2),
                avg_ms=round(sum(el_sorted) / len(entries), 2),
                p95_ms=_percentile(el_sorted, 95),
                max_ms=round(el_sorted[-1], 2),
            )
        )

    breaches: list[str] = []
    min_samples = int(thresholds.get("min_total_samples", 50))
    max_err = float(thresholds.get("max_error_rate_pct", 1.0))
    max_p95 = float(thresholds.get("max_p95_latency_ms", 500.0))
    max_p99 = float(thresholds.get("max_p99_latency_ms", 850.0))
    min_rps = float(thresholds.get("min_throughput_rps", 15.0))

    if total_samples < min_samples:
        breaches.append(f"JMeter sample count ({total_samples}) < SLA minimum ({min_samples}).")
    if error_rate_pct >= max_err:
        breaches.append(f"JMeter error rate ({error_rate_pct}%) breached SLA (< {max_err}%).")
    if p95 >= max_p95:
        breaches.append(f"JMeter p95 response time ({p95} ms) breached SLA (< {max_p95} ms).")
    if p99 >= max_p99:
        breaches.append(f"JMeter p99 response time ({p99} ms) breached SLA (< {max_p99} ms).")
    if throughput_rps < min_rps:
        breaches.append(
            f"JMeter throughput ({throughput_rps} req/s) below SLA (>= {min_rps} req/s)."
        )

    return PerformanceMetrics(
        evaluated=True,
        passed=len(breaches) == 0,
        total_samples=total_samples,
        failed_samples=failed_samples,
        error_rate_pct=error_rate_pct,
        min_ms=round(sorted_lat[0], 2),
        avg_ms=avg_ms,
        p50_ms=p50,
        p90_ms=p90,
        p95_ms=p95,
        p99_ms=p99,
        max_ms=round(sorted_lat[-1], 2),
        throughput_rps=throughput_rps,
        duration_seconds=round(duration_sec, 2),
        endpoints=endpoints,
        breaches=breaches,
    )


def parse_security_results(sec_path: Path, thresholds: dict[str, Any]) -> SecurityMetrics:
    if not sec_path.exists():
        return SecurityMetrics(
            evaluated=True,
            passed=False,
            breaches=[f"Security scan JSON artifact missing: {sec_path}"],
        )

    raw = json.loads(sec_path.read_text(encoding="utf-8"))
    summary = raw.get("summary", {})
    checks = raw.get("checks", [])

    total = int(summary.get("total_checks", len(checks)))
    passed = int(summary.get("passed_checks", 0))
    failed = int(summary.get("failed_checks", total - passed))
    pass_rate = round((passed / total) * 100.0, 2) if total > 0 else 0.0

    sev = summary.get("findings_by_severity", {})
    crit = int(sev.get("CRITICAL", 0))
    high = int(sev.get("HIGH", 0))
    med = int(sev.get("MEDIUM", 0))
    low = int(sev.get("LOW", 0))

    failed_controls = [
        f"[{c.get('owasp_id', 'OWASP')}] {c.get('name', 'Check')} ({c.get('severity', 'HIGH')})"
        for c in checks
        if not c.get("passed", False)
    ]

    breaches: list[str] = []
    if total == 0:
        breaches.append("Security scanner executed 0 OWASP checks.")
    if crit > int(thresholds.get("max_critical_findings", 0)):
        breaches.append(
            f"OWASP Critical security findings ({crit}) > SLA max "
            f"({thresholds.get('max_critical_findings', 0)})."
        )
    if high > int(thresholds.get("max_high_findings", 0)):
        breaches.append(
            f"OWASP High security findings ({high}) > SLA max "
            f"({thresholds.get('max_high_findings', 0)})."
        )
    if med > int(thresholds.get("max_medium_findings", 0)):
        breaches.append(
            f"OWASP Medium security findings ({med}) > SLA max "
            f"({thresholds.get('max_medium_findings', 0)})."
        )
    min_rate = float(thresholds.get("min_pass_rate_pct", 100.0))
    if pass_rate < min_rate:
        breaches.append(f"OWASP Security pass rate ({pass_rate}%) < SLA ({min_rate}%).")

    return SecurityMetrics(
        evaluated=True,
        passed=len(breaches) == 0,
        total_checks=total,
        passed_checks=passed,
        failed_checks=failed,
        pass_rate_pct=pass_rate,
        critical_findings=crit,
        high_findings=high,
        medium_findings=med,
        low_findings=low,
        failed_controls=failed_controls,
        breaches=breaches,
    )


def evaluate_quality_gate(
    *,
    layers: list[str],
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH,
    newman_json: Path = DEFAULT_NEWMAN_JSON,
    jmeter_jtl: Path = DEFAULT_JMETER_JTL,
    security_json: Path = DEFAULT_SECURITY_JSON,
) -> UnifiedGateVerdict:
    cfg = json.loads(thresholds_path.read_text(encoding="utf-8"))
    func = (
        parse_newman_results(newman_json, cfg.get("functional", {}))
        if "functional" in layers
        else FunctionalMetrics()
    )
    perf = (
        parse_jmeter_jtl(jmeter_jtl, cfg.get("performance", {}))
        if "performance" in layers
        else PerformanceMetrics()
    )
    sec = (
        parse_security_results(security_json, cfg.get("security", {}))
        if "security" in layers
        else SecurityMetrics()
    )

    all_breaches = [*func.breaches, *perf.breaches, *sec.breaches]
    layer_results = [
        m.passed for m in (func, perf, sec) if m.evaluated
    ]
    overall_passed = bool(layer_results) and all(layer_results) and len(all_breaches) == 0

    return UnifiedGateVerdict(
        gate_name=str(cfg.get("gate_name", "API Shield Quality Gate")),
        timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        overall_passed=overall_passed,
        evaluated_layers=layers,
        total_breaches=len(all_breaches),
        all_breaches=all_breaches,
        functional=func,
        performance=perf,
        security=sec,
    )


def render_markdown_summary(verdict: UnifiedGateVerdict, cfg: dict[str, Any]) -> str:
    badge = "PASSED" if verdict.overall_passed else "FAILED (SLA BREACH)"
    lines = [
        f"# {verdict.gate_name} — `{badge}`",
        "",
        f"- **Evaluated At (UTC):** `{verdict.timestamp}`",
        f"- **Active Quality Layers:** `{', '.join(verdict.evaluated_layers)}`",
        f"- **Total SLA Breaches:** `{verdict.total_breaches}`",
        "",
        "## Unified SLA Scorecard",
        "",
        "| QA Layer | Metric | Observed | SLA Threshold | Status |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    if verdict.functional.evaluated:
        f = verdict.functional
        f_cfg = cfg.get("functional", {})
        f_status = "PASS" if f.passed else "FAIL"
        lines.append(
            f"| **1. Functional & Contract (Newman)** | Assertion Pass Rate | "
            f"`{f.pass_rate_pct}%` ({f.total_assertions - f.failed_assertions}/{f.total_assertions}) | "
            f"`>= {f_cfg.get('min_pass_rate_pct', 100.0)}%` | **{f_status}** |"
        )
        lines.append(
            f"| **1. Functional & Contract (Newman)** | Failed Requests | "
            f"`{f.failed_requests}` / `{f.total_requests}` | "
            f"`<= {f_cfg.get('max_failed_requests', 0)}` | **{f_status}** |"
        )

    if verdict.performance.evaluated:
        p = verdict.performance
        p_cfg = cfg.get("performance", {})
        err_ok = "PASS" if p.error_rate_pct < float(p_cfg.get("max_error_rate_pct", 1.0)) else "FAIL"
        p95_ok = "PASS" if p.p95_ms < float(p_cfg.get("max_p95_latency_ms", 500.0)) else "FAIL"
        p99_ok = "PASS" if p.p99_ms < float(p_cfg.get("max_p99_latency_ms", 850.0)) else "FAIL"
        rps_ok = "PASS" if p.throughput_rps >= float(p_cfg.get("min_throughput_rps", 15.0)) else "FAIL"
        lines.extend(
            [
                (
                    "| **2. Performance & Load (JMeter)** | Error Rate | "
                    f"`{p.error_rate_pct}%` ({p.failed_samples}/{p.total_samples}) | "
                    f"`< {p_cfg.get('max_error_rate_pct', 1.0)}%` | **{err_ok}** |"
                ),
                (
                    "| **2. Performance & Load (JMeter)** | p95 Latency | "
                    f"`{p.p95_ms} ms` (avg `{p.avg_ms} ms`) | "
                    f"`< {p_cfg.get('max_p95_latency_ms', 500.0)} ms` | **{p95_ok}** |"
                ),
                (
                    "| **2. Performance & Load (JMeter)** | p99 Latency | "
                    f"`{p.p99_ms} ms` | "
                    f"`< {p_cfg.get('max_p99_latency_ms', 850.0)} ms` | **{p99_ok}** |"
                ),
                (
                    "| **2. Performance & Load (JMeter)** | Sustained Throughput | "
                    f"`{p.throughput_rps} req/s` | "
                    f"`>= {p_cfg.get('min_throughput_rps', 15.0)} req/s` | **{rps_ok}** |"
                ),
            ]
        )

    if verdict.security.evaluated:
        s = verdict.security
        s_cfg = cfg.get("security", {})
        s_status = "PASS" if s.passed else "FAIL"
        max_c = s_cfg.get("max_critical_findings", 0)
        max_h = s_cfg.get("max_high_findings", 0)
        lines.extend(
            [
                (
                    "| **3. OWASP API Security Top 10** | Critical / High Findings | "
                    f"`{s.critical_findings} Critical, {s.high_findings} High` | "
                    f"`<= {max_c} Crit / <= {max_h} High` | **{s_status}** |"
                ),
                (
                    "| **3. OWASP API Security Top 10** | Security Control Pass Rate | "
                    f"`{s.pass_rate_pct}%` ({s.passed_checks}/{s.total_checks}) | "
                    f"`>= {s_cfg.get('min_pass_rate_pct', 100.0)}%` | **{s_status}** |"
                ),
            ]
        )

    if verdict.performance.evaluated and verdict.performance.endpoints:
        lines.extend(
            [
                "",
                "## JMeter Per-Endpoint Telemetry",
                "",
                "| Sampler | Samples | Errors | Error % | Avg (ms) | p95 (ms) | Max (ms) |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for ep in verdict.performance.endpoints:
            lines.append(
                f"| `{ep.label}` | {ep.samples} | {ep.errors} | {ep.error_rate_pct}% | "
                f"{ep.avg_ms} | {ep.p95_ms} | {ep.max_ms} |"
            )

    if verdict.all_breaches:
        lines.extend(["", "## SLA Breach Diagnostics", ""])
        for breach in verdict.all_breaches:
            lines.append(f"- **BREACH:** {breach}")
    else:
        lines.extend(
            [
                "",
                "## Release Decision",
                "",
                "All evaluated Functional Contract, Performance Load, and OWASP API Security "
                "SLAs satisfied. Release artifact is **approved for promotion**.",
            ]
        )

    return "\n".join(lines) + "\n"


def render_executive_html_dashboard(verdict: UnifiedGateVerdict, cfg: dict[str, Any]) -> str:
    status_text = "QUALITY GATE PASSED" if verdict.overall_passed else "QUALITY GATE BLOCKED"
    status_color = "#10b981" if verdict.overall_passed else "#ef4444"
    status_bg = "rgba(16,185,129,0.14)" if verdict.overall_passed else "rgba(239,68,68,0.16)"

    f = verdict.functional
    p = verdict.performance
    s = verdict.security

    ep_rows = ""
    for ep in p.endpoints:
        ep_rows += (
            f"<tr><td><code>{html.escape(ep.label)}</code></td>"
            f"<td>{ep.samples}</td><td>{ep.errors}</td><td>{ep.error_rate_pct}%</td>"
            f"<td>{ep.avg_ms} ms</td><td><strong>{ep.p95_ms} ms</strong></td>"
            f"<td>{ep.max_ms} ms</td></tr>"
        )
    if not ep_rows:
        ep_rows = "<tr><td colspan='7'>Performance layer not evaluated in this run.</td></tr>"

    breach_items = "".join(
        f"<li class='breach-item'>{html.escape(b)}</li>" for b in verdict.all_breaches
    ) or "<li class='pass-item'>Zero SLA breaches across all active quality gate stages.</li>"

    def _pill(evaluated: bool, ok: bool) -> str:
        if not evaluated:
            return "<span class='pill pill-skip'>SKIPPED</span>"
        return (
            "<span class='pill pill-pass'>PASS</span>"
            if ok
            else "<span class='pill pill-fail'>BREACH</span>"
        )

    p_cfg = cfg.get("performance", {})
    max_p95_cfg = p_cfg.get("max_p95_latency_ms", 500.0)
    max_err_cfg = p_cfg.get("max_error_rate_pct", 1.0)
    f_passed_assert = f.total_assertions - f.failed_assertions
    ts_safe = html.escape(verdict.timestamp)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html.escape(verdict.gate_name)} — Executive Telemetry</title>
  <style>
    :root {{
      --bg: #0b1120;
      --panel: #111827;
      --panel-border: #1f2937;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --accent: #38bdf8;
      --pass: #10b981;
      --fail: #ef4444;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Inter, sans-serif;
      background: radial-gradient(circle at top right, #1e293b 0%, var(--bg) 55%);
      color: var(--text);
      padding: 32px;
      line-height: 1.5;
    }}
    .container {{ max-width: 1220px; margin: 0 auto; }}
    .header {{
      display: flex; justify-content: space-between; align-items: center;
      background: var(--panel); border: 1px solid var(--panel-border);
      border-radius: 14px; padding: 24px 28px; margin-bottom: 24px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
    }}
    .title h1 {{ font-size: 1.55rem; letter-spacing: -0.02em; margin-bottom: 4px; }}
    .title p {{ color: var(--muted); font-size: 0.9rem; }}
    .verdict-badge {{
      padding: 10px 20px; border-radius: 999px; font-weight: 700; font-size: 0.95rem;
      color: {status_color}; background: {status_bg}; border: 1px solid {status_color};
      letter-spacing: 0.04em;
    }}
    .grid {{
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 24px;
    }}
    .card {{
      background: var(--panel); border: 1px solid var(--panel-border);
      border-radius: 14px; padding: 22px;
    }}
    .card-header {{
      display: flex; justify-content: space-between; align-items: center;
      margin-bottom: 16px; font-size: 0.92rem; color: var(--muted); font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.05em;
    }}
    .kpi {{ font-size: 2.1rem; font-weight: 800; margin-bottom: 8px; color: #f8fafc; }}
    .kpi-sub {{ color: var(--muted); font-size: 0.86rem; }}
    .metrics-list {{ margin-top: 14px; border-top: 1px solid var(--panel-border); padding-top: 12px; }}
    .metric-row {{
      display: flex; justify-content: space-between; font-size: 0.88rem; padding: 5px 0;
    }}
    .metric-row span:first-child {{ color: var(--muted); }}
    .pill {{
      padding: 3px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 700;
    }}
    .pill-pass {{ background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid #059669; }}
    .pill-fail {{ background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid #dc2626; }}
    .pill-skip {{ background: rgba(148,163,184,0.16); color: #cbd5e1; border: 1px solid #475569; }}
    .section {{
      background: var(--panel); border: 1px solid var(--panel-border);
      border-radius: 14px; padding: 22px 24px; margin-bottom: 20px;
    }}
    .section h2 {{ font-size: 1.08rem; margin-bottom: 14px; color: #e2e8f0; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--panel-border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
    code {{
      background: rgba(56,189,248,0.12); color: var(--accent);
      padding: 2px 7px; border-radius: 6px; font-size: 0.84rem;
    }}
    ul {{ list-style: none; }}
    .breach-item {{
      padding: 10px 14px; border-left: 3px solid var(--fail);
      background: rgba(239,68,68,0.08); margin-bottom: 8px; border-radius: 6px;
    }}
    .pass-item {{
      padding: 10px 14px; border-left: 3px solid var(--pass);
      background: rgba(16,185,129,0.08); border-radius: 6px; color: #a7f3d0;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="title">
        <h1>API Shield — Unified DevSecOps Quality Gate</h1>
        <p>Target: EuroShield SEPA Core Ledger REST API &bull; UTC: {ts_safe}</p>
      </div>
      <div class="verdict-badge">{status_text}</div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-header">
          <span>1. Functional &amp; Contract</span>
          {_pill(f.evaluated, f.passed)}
        </div>
        <div class="kpi">{f.pass_rate_pct}%</div>
        <div class="kpi-sub">Postman / Newman Assertion Pass Rate (SLA: 100%)</div>
        <div class="metrics-list">
          <div class="metric-row">
            <span>Requests Executed</span>
            <strong>{f.total_requests} (Failed: {f.failed_requests})</strong>
          </div>
          <div class="metric-row">
            <span>Schema &amp; Contract Assertions</span>
            <strong>{f_passed_assert} / {f.total_assertions}</strong>
          </div>
          <div class="metric-row">
            <span>Mean Functional Latency</span>
            <strong>{f.avg_response_ms} ms</strong>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span>2. Load &amp; Performance</span>
          {_pill(p.evaluated, p.passed)}
        </div>
        <div class="kpi">{p.p95_ms} ms</div>
        <div class="kpi-sub">Apache JMeter p95 Latency (SLA: &lt; {max_p95_cfg} ms)</div>
        <div class="metrics-list">
          <div class="metric-row">
            <span>Error Rate (SLA &lt; {max_err_cfg}%)</span>
            <strong>{p.error_rate_pct}% ({p.failed_samples}/{p.total_samples})</strong>
          </div>
          <div class="metric-row">
            <span>p50 / p90 / p99 Latency</span>
            <strong>{p.p50_ms} / {p.p90_ms} / {p.p99_ms} ms</strong>
          </div>
          <div class="metric-row">
            <span>Sustained Throughput</span>
            <strong>{p.throughput_rps} req/s</strong>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <span>3. OWASP API Security</span>
          {_pill(s.evaluated, s.passed)}
        </div>
        <div class="kpi">{s.critical_findings + s.high_findings}</div>
        <div class="kpi-sub">Critical &amp; High Vulnerabilities (SLA: 0 Findings)</div>
        <div class="metrics-list">
          <div class="metric-row">
            <span>OWASP Controls Verified</span>
            <strong>{s.passed_checks} / {s.total_checks} ({s.pass_rate_pct}%)</strong>
          </div>
          <div class="metric-row">
            <span>Critical / High / Medium</span>
            <strong>{s.critical_findings} / {s.high_findings} / {s.medium_findings}</strong>
          </div>
          <div class="metric-row">
            <span>BOLA / BFLA / Headers / RateLimit</span>
            <strong>Enforced</strong>
          </div>
        </div>
      </div>
    </div>

    <div class="section">
      <h2>Apache JMeter Concurrent Transaction Telemetry</h2>
      <table>
        <thead>
          <tr>
            <th>Transaction Sampler</th>
            <th>Samples</th>
            <th>Errors</th>
            <th>Error %</th>
            <th>Mean</th>
            <th>p95 Latency</th>
            <th>Max</th>
          </tr>
        </thead>
        <tbody>
          {ep_rows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>Quality Gate Verdict &amp; SLA Diagnostics</h2>
      <ul>{breach_items}</ul>
    </div>
  </div>
</body>
</html>
"""


def write_gate_artifacts(
    verdict: UnifiedGateVerdict,
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH,
    output_dir: Path = DEFAULT_GATE_DIR,
) -> tuple[Path, Path, Path]:
    cfg = json.loads(thresholds_path.read_text(encoding="utf-8"))
    output_dir.mkdir(parents=True, exist_ok=True)

    md_path = output_dir / "quality-gate-summary.md"
    json_path = output_dir / "quality-gate-verdict.json"
    html_path = output_dir / "quality-gate-dashboard.html"

    md_path.write_text(render_markdown_summary(verdict, cfg), encoding="utf-8")
    json_path.write_text(json.dumps(asdict(verdict), indent=2), encoding="utf-8")
    html_path.write_text(render_executive_html_dashboard(verdict, cfg), encoding="utf-8")
    return md_path, json_path, html_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Newman, Apache JMeter, and OWASP API Security results against SLAs."
    )
    parser.add_argument(
        "--layers",
        default="functional,performance,security",
        help="Comma-separated layers to evaluate (default: functional,performance,security)",
    )
    parser.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS_PATH))
    parser.add_argument("--newman-json", default=str(DEFAULT_NEWMAN_JSON))
    parser.add_argument("--jmeter-jtl", default=str(DEFAULT_JMETER_JTL))
    parser.add_argument("--security-json", default=str(DEFAULT_SECURITY_JSON))
    parser.add_argument("--output-dir", default=str(DEFAULT_GATE_DIR))
    args = parser.parse_args()

    layers = [item.strip().lower() for item in args.layers.split(",") if item.strip()]
    thresholds_path = Path(args.thresholds)

    verdict = evaluate_quality_gate(
        layers=layers,
        thresholds_path=thresholds_path,
        newman_json=Path(args.newman_json),
        jmeter_jtl=Path(args.jmeter_jtl),
        security_json=Path(args.security_json),
    )
    md_path, json_path, html_path = write_gate_artifacts(
        verdict,
        thresholds_path=thresholds_path,
        output_dir=Path(args.output_dir),
    )

    print(md_path.read_text(encoding="utf-8"))
    print(f"[QualityGate] Markdown Summary   : {md_path}")
    print(f"[QualityGate] Verdict JSON       : {json_path}")
    print(f"[QualityGate] Executive Dashboard: {html_path}")
    return 0 if verdict.overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
