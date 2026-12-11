"""Unified One-Command API Quality Gate Runner (Newman + Apache JMeter + OWASP Security + SLA)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.api_server_helper import ensure_demo_api_running
from scripts.evaluate_sla import evaluate_quality_gate, write_gate_artifacts
from scripts.run_jmeter import run_jmeter_load_test
from scripts.run_newman import run_newman_suite
from security.owasp_api_scanner import run_security_audit

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_full_pipeline(
    base_url: str,
    threads: int,
    ramp_up: int,
    loops: int,
    allow_spawn: bool,
) -> int:
    """Execute all 3 QA verification layers against one managed API lifecycle, then gate SLAs."""
    with ensure_demo_api_running(base_url, allow_spawn=allow_spawn):
        print("=" * 78)
        print("STAGE 1 / 4 : Functional & JSON Schema Contract Suite (Postman / Newman)")
        print("=" * 78)
        run_newman_suite(base_url=base_url, allow_spawn=False)

        print("\n" + "=" * 78)
        print("STAGE 2 / 4 : Concurrent Load & Performance Suite (Apache JMeter 5.6.3)")
        print("=" * 78)
        run_jmeter_load_test(
            base_url=base_url,
            threads=threads,
            ramp_up=ramp_up,
            loops=loops,
            allow_spawn=False,
        )

        print("\n" + "=" * 78)
        print("STAGE 3 / 4 : OWASP API Security Top 10 Automated Sanity Audit")
        print("=" * 78)
        run_security_audit(base_url=base_url, allow_spawn=False)

    print("\n" + "=" * 78)
    print("STAGE 4 / 4 : Unified DevSecOps SLA Quality Gate Verdict")
    print("=" * 78)
    verdict = evaluate_quality_gate(layers=["functional", "performance", "security"])
    md_path, json_path, html_path = write_gate_artifacts(verdict)
    print(md_path.read_text(encoding="utf-8"))
    print(f"[UnifiedGate] Summary Markdown   : {md_path}")
    print(f"[UnifiedGate] Verdict JSON       : {json_path}")
    print(f"[UnifiedGate] Executive Dashboard: {html_path}")
    return 0 if verdict.overall_passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute full API Shield 3-layer Quality Gate pipeline end-to-end."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("API_BASE_URL", "http://127.0.0.1:8000"),
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=int(os.getenv("JMETER_THREADS", "25")),
    )
    parser.add_argument(
        "--ramp-up",
        type=int,
        default=int(os.getenv("JMETER_RAMP_UP", "5")),
    )
    parser.add_argument(
        "--loops",
        type=int,
        default=int(os.getenv("JMETER_LOOPS", "10")),
    )
    parser.add_argument("--skip-server-spawn", action="store_true")
    args = parser.parse_args()
    return run_full_pipeline(
        base_url=args.base_url,
        threads=args.threads,
        ramp_up=args.ramp_up,
        loops=args.loops,
        allow_spawn=not args.skip_server_spawn,
    )


if __name__ == "__main__":
    raise SystemExit(main())
