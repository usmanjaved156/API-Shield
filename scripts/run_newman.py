"""Headless Postman/Newman Functional & Contract Suite Runner with htmlextra reporting."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.api_server_helper import ensure_demo_api_running

REPO_ROOT = Path(__file__).resolve().parent.parent
COLLECTION_PATH = REPO_ROOT / "postman" / "API_Shield_Functional_Contract.postman_collection.json"
ENVIRONMENT_PATH = REPO_ROOT / "postman" / "API_Shield_Local.postman_environment.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "reports" / "newman"


def resolve_newman_binary() -> str:
    """Locate local node_modules/.bin/newman across Windows, Linux, and macOS."""
    local_candidates = [
        REPO_ROOT / "node_modules" / ".bin" / ("newman.cmd" if os.name == "nt" else "newman"),
        REPO_ROOT / "node_modules" / ".bin" / "newman",
    ]
    for candidate in local_candidates:
        if candidate.exists():
            return str(candidate)
    global_bin = shutil.which("newman")
    if global_bin:
        return global_bin
    raise FileNotFoundError(
        "Newman CLI not found. Run 'npm ci' or 'npm install' in the repository root first."
    )


def run_newman_suite(
    base_url: str,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    allow_spawn: bool = True,
) -> int:
    """Execute Postman collection via Newman with CLI, JSON, JUnit XML, and htmlextra outputs."""
    output_dir.mkdir(parents=True, exist_ok=True)
    html_report = output_dir / "newman-report.html"
    json_report = output_dir / "newman-results.json"
    junit_report = output_dir / "newman-junit.xml"

    newman_bin = resolve_newman_binary()
    cmd = [
        newman_bin,
        "run",
        str(COLLECTION_PATH),
        "-e",
        str(ENVIRONMENT_PATH),
        "--env-var",
        f"base_url={base_url}",
        "-r",
        "cli,json,junit,htmlextra",
        "--reporter-json-export",
        str(json_report),
        "--reporter-junit-export",
        str(junit_report),
        "--reporter-htmlextra-export",
        str(html_report),
        "--reporter-htmlextra-title",
        "API Shield — Functional & Contract Quality Gate",
        "--reporter-htmlextra-browserTitle",
        "API Shield Newman Report",
        "--reporter-htmlextra-darkTheme",
        "--reporter-htmlextra-logs",
        "--timeout-request",
        "10000",
    ]

    with ensure_demo_api_running(base_url, allow_spawn=allow_spawn):
        print(f"[Newman] Executing Functional & Contract Suite against {base_url} ...")
        completed = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
        print(f"[Newman] HTML Report : {html_report}")
        print(f"[Newman] JSON Summary: {json_report}")
        print(f"[Newman] JUnit XML   : {junit_report}")
        return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run API Shield Postman Functional & Contract Suite via headless Newman."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("API_BASE_URL", "http://127.0.0.1:8000"),
        help="Target REST API base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Directory for Newman HTML, JSON, and JUnit reports",
    )
    parser.add_argument(
        "--skip-server-spawn",
        action="store_true",
        help="Do not auto-spawn local demo-api if target is unreachable",
    )
    args = parser.parse_args()
    return run_newman_suite(
        base_url=args.base_url,
        output_dir=Path(args.output_dir),
        allow_spawn=not args.skip_server_spawn,
    )


if __name__ == "__main__":
    raise SystemExit(main())
