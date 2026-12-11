"""Non-GUI Apache JMeter 5.6.3 Load Test Runner with automatic binary provisioning."""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.api_server_helper import ensure_demo_api_running

REPO_ROOT = Path(__file__).resolve().parent.parent
JMETER_VERSION = "5.6.3"
JMETER_ARCHIVE_URLS = [
    f"https://dlcdn.apache.org//jmeter/binaries/apache-jmeter-{JMETER_VERSION}.tgz",
    f"https://archive.apache.org/dist/jmeter/binaries/apache-jmeter-{JMETER_VERSION}.tgz",
]
TOOLS_DIR = REPO_ROOT / ".tools"
LOCAL_JMETER_HOME = TOOLS_DIR / f"apache-jmeter-{JMETER_VERSION}"
TEST_PLAN_PATH = REPO_ROOT / "jmeter" / "api_shield_load_test.jmx"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "reports" / "jmeter"


def _executable_for_home(jmeter_home: Path) -> Path:
    bin_name = "jmeter.bat" if os.name == "nt" else "jmeter"
    return jmeter_home / "bin" / bin_name


def ensure_jmeter_binary() -> str:
    """Locate Apache JMeter on PATH/JMETER_HOME or auto-bootstrap 5.6.3 into .tools/."""
    env_home = os.getenv("JMETER_HOME")
    if env_home:
        candidate = _executable_for_home(Path(env_home))
        if candidate.exists():
            return str(candidate)

    on_path = shutil.which("jmeter.bat" if os.name == "nt" else "jmeter") or shutil.which("jmeter")
    if on_path:
        return on_path

    cached = _executable_for_home(LOCAL_JMETER_HOME)
    if cached.exists():
        return str(cached)

    if not shutil.which("java"):
        raise RuntimeError("Java 17+ runtime is required to execute Apache JMeter.")

    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    archive_path = TOOLS_DIR / f"apache-jmeter-{JMETER_VERSION}.tgz"

    last_err: Exception | None = None
    for url in JMETER_ARCHIVE_URLS:
        try:
            print(f"[JMeter] Provisioning Apache JMeter {JMETER_VERSION} from {url} ...")
            urllib.request.urlretrieve(url, archive_path)
            break
        except Exception as exc:  # noqa: BLE001
            last_err = exc
    else:
        raise RuntimeError(f"Unable to download Apache JMeter {JMETER_VERSION}: {last_err}")

    print(f"[JMeter] Extracting Apache JMeter {JMETER_VERSION} into {TOOLS_DIR} ...")
    with tarfile.open(archive_path, "r:gz") as tar:
        tar.extractall(path=TOOLS_DIR, filter="data")
    archive_path.unlink(missing_ok=True)

    unix_script = LOCAL_JMETER_HOME / "bin" / "jmeter"
    if unix_script.exists() and os.name != "nt":
        unix_script.chmod(unix_script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    if not cached.exists():
        raise FileNotFoundError(f"Expected JMeter launcher not found at {cached}")
    return str(cached)


def run_jmeter_load_test(
    base_url: str,
    threads: int = 25,
    ramp_up: int = 5,
    loops: int = 10,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    allow_spawn: bool = True,
) -> int:
    """Run Apache JMeter in non-GUI mode and generate .jtl telemetry + HTML Dashboard."""
    jmeter_bin = ensure_jmeter_binary()
    parsed = urlparse(base_url)
    protocol = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if protocol == "https" else 80)

    output_dir.mkdir(parents=True, exist_ok=True)
    jtl_path = output_dir / "results.jtl"
    dashboard_dir = output_dir / "html-dashboard"
    jmeter_log = output_dir / "jmeter-execution.log"

    if jtl_path.exists():
        jtl_path.unlink()
    if dashboard_dir.exists():
        shutil.rmtree(dashboard_dir)

    cmd = [
        jmeter_bin,
        "-n",
        "-t",
        str(TEST_PLAN_PATH),
        "-l",
        str(jtl_path),
        "-j",
        str(jmeter_log),
        "-e",
        "-o",
        str(dashboard_dir),
        f"-Jprotocol={protocol}",
        f"-Jhost={host}",
        f"-Jport={port}",
        f"-Jthreads={threads}",
        f"-Jrampup={ramp_up}",
        f"-Jloops={loops}",
        "-Jjmeter.reportgenerator.overall_granularity=1000",
    ]

    with ensure_demo_api_running(base_url, allow_spawn=allow_spawn):
        print(
            f"[JMeter] Running non-GUI load test against {base_url} "
            f"(threads={threads}, rampup={ramp_up}s, loops={loops}) ..."
        )
        completed = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
        print(f"[JMeter] JTL Telemetry : {jtl_path}")
        print(f"[JMeter] HTML Dashboard: {dashboard_dir / 'index.html'}")
        return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute Apache JMeter non-GUI load test and generate HTML dashboard."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("API_BASE_URL", "http://127.0.0.1:8000"),
        help="Target REST API base URL",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=int(os.getenv("JMETER_THREADS", "25")),
        help="Concurrent virtual users (default: 25)",
    )
    parser.add_argument(
        "--ramp-up",
        type=int,
        default=int(os.getenv("JMETER_RAMP_UP", "5")),
        help="Ramp-up period in seconds (default: 5)",
    )
    parser.add_argument(
        "--loops",
        type=int,
        default=int(os.getenv("JMETER_LOOPS", "10")),
        help="Iterations per virtual user (default: 10)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Output folder for results.jtl and html-dashboard/",
    )
    parser.add_argument(
        "--skip-server-spawn",
        action="store_true",
        help="Do not auto-spawn demo-api if unreachable",
    )
    args = parser.parse_args()
    return run_jmeter_load_test(
        base_url=args.base_url,
        threads=args.threads,
        ramp_up=args.ramp_up,
        loops=args.loops,
        output_dir=Path(args.output_dir),
        allow_spawn=not args.skip_server_spawn,
    )


if __name__ == "__main__":
    raise SystemExit(main())
