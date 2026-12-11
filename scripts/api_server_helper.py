"""Managed lifecycle helper for auto-spawning EuroShield Demo API during local/CI test runs."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent


def is_api_healthy(base_url: str, timeout: float = 1.5) -> bool:
    """Return True if the target REST API /health endpoint responds with HTTP 200."""
    try:
        resp = requests.get(f"{base_url.rstrip('/')}/health", timeout=timeout)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def wait_for_api(base_url: str, max_wait_seconds: float = 20.0) -> bool:
    """Poll /health until ready or timeout expires."""
    deadline = time.monotonic() + max_wait_seconds
    while time.monotonic() < deadline:
        if is_api_healthy(base_url):
            return True
        time.sleep(0.25)
    return False


@contextlib.contextmanager
def ensure_demo_api_running(base_url: str, allow_spawn: bool = True) -> Iterator[bool]:
    """Ensure target API is reachable; spawn local uvicorn subprocess if needed and tear down after."""
    if is_api_healthy(base_url):
        yield False
        return

    if not allow_spawn:
        raise RuntimeError(
            f"Target API at {base_url} is not reachable and --skip-server-spawn was set."
        )

    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8000

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--app-dir",
        str(REPO_ROOT / "demo-api"),
        "--host",
        host,
        "--port",
        str(port),
        "--no-server-header",
        "--log-level",
        "warning",
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        env=os.environ.copy(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        if not wait_for_api(base_url, max_wait_seconds=20.0):
            stderr_out = ""
            if proc.stderr:
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Failed to boot local demo-api at {base_url}. Details: {stderr_out}")
        yield True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
