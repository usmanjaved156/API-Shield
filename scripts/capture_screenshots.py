"""Automated High-DPI portfolio screenshot generator for generated HTML dashboards & OpenAPI UI."""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.api_server_helper import ensure_demo_api_running

REPO_ROOT = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = REPO_ROOT / "docs" / "screenshots"


def _find_chromium_binary() -> str:
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
        shutil.which("chromium-browser") or "",
    ]
    for path in candidates:
        if path and Path(path).exists():
            return path
    raise FileNotFoundError("Chrome/Chromium/Edge binary not found for headless screenshot capture.")


def _capture(
    browser_bin: str,
    target_url: str,
    dest: Path,
    width: int = 1440,
    height: int = 980,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        browser_bin,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--allow-file-access-from-files",
        f"--window-size={width},{height}",
        "--force-device-scale-factor=2",
        "--virtual-time-budget=3500",
        f"--screenshot={dest}",
        target_url,
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"[Screenshot] Captured {dest.name} ({dest.stat().st_size // 1024} KB)")


def main() -> int:
    browser = _find_chromium_binary()
    targets = [
        (
            (REPO_ROOT / "reports" / "quality-gate" / "quality-gate-dashboard.html").as_uri(),
            SCREENSHOTS_DIR / "01-unified-quality-gate-dashboard.png",
            1440,
            960,
        ),
        (
            (REPO_ROOT / "reports" / "newman" / "newman-report.html").as_uri(),
            SCREENSHOTS_DIR / "02-newman-htmlextra-report.png",
            1440,
            980,
        ),
        (
            (REPO_ROOT / "reports" / "jmeter" / "html-dashboard" / "index.html").as_uri(),
            SCREENSHOTS_DIR / "03-jmeter-performance-dashboard.png",
            1440,
            980,
        ),
        (
            (REPO_ROOT / "reports" / "security" / "security-report.html").as_uri(),
            SCREENSHOTS_DIR / "04-owasp-security-audit-report.png",
            1440,
            1020,
        ),
    ]

    for uri, out_file, w, h in targets:
        _capture(browser, uri, out_file, width=w, height=h)

    base_url = "http://127.0.0.1:8000"
    with ensure_demo_api_running(base_url, allow_spawn=True):
        time.sleep(0.5)
        _capture(
            browser,
            f"{base_url}/docs",
            SCREENSHOTS_DIR / "05-euroshield-openapi-swagger.png",
            width=1440,
            height=1020,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
