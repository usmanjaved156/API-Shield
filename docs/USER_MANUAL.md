# API Shield — Complete Step-by-Step User & Operations Manual

This manual provides end-to-end instructions for installing, running, exploring, customizing, and troubleshooting every component of **API Shield**:
1. **EuroShield SEPA Core Ledger Demo REST API** (`demo-api/`)
2. **Layer 1 — Postman & Headless Newman (`htmlextra`) Contract Testing** (`postman/`)
3. **Layer 2 — Apache JMeter 5.6.3 Concurrent Load & APDEX Testing** (`jmeter/`)
4. **Layer 3 — Python OWASP API Security Top 10 (2023) Automated Auditor** (`security/`)
5. **Layer 4 — Unified SLA Quality Gate Evaluator & Executive Telemetry** (`scripts/evaluate_sla.py`)
6. **Docker Compose, Jenkins & GitHub Actions CI/CD Operations**

---

## Table of Contents

1. [System Requirements & One-Time Setup](#1-system-requirements--one-time-setup)
2. [One-Command Unified Quality Gate Walkthrough](#2-one-command-unified-quality-gate-walkthrough)
3. [Exploring the EuroShield SEPA Demo REST API Manually](#3-exploring-the-euroshield-sepa-demo-rest-api-manually)
4. [Layer 1 Manual — Postman Desktop GUI & Newman CLI](#4-layer-1-manual--postman-desktop-gui--newman-cli)
5. [Layer 2 Manual — Apache JMeter 5.6.3 Load Testing](#5-layer-2-manual--apache-jmeter-563-load-testing)
6. [Layer 3 Manual — OWASP API Security Top 10 Scanner](#6-layer-3-manual--owasp-api-security-top-10-scanner)
7. [Customizing SLA Thresholds & Running Breach Simulations](#7-customizing-sla-thresholds--running-breach-simulations)
8. [Docker Compose Containerized Execution](#8-docker-compose-containerized-execution)
9. [Jenkins & GitHub Actions CI/CD Configuration](#9-jenkins--github-actions-cicd-configuration)
10. [Generated Report Artifacts Reference](#10-generated-report-artifacts-reference)
11. [Troubleshooting & FAQ](#11-troubleshooting--faq)

---

## 1. System Requirements & One-Time Setup

### Required Software

| Tool | Minimum Version | Purpose |
| :--- | :--- | :--- |
| **Python** | `3.11+` (tested on `3.11`, `3.12`, `3.13`) | Runs `demo-api` (FastAPI/Uvicorn), OWASP scanner, and SLA evaluator |
| **Node.js & npm** | `20.0+` | Runs headless **Newman** and `newman-reporter-htmlextra` |
| **Java JRE / JDK** | `17+` (Java 21 LTS recommended) | Runs **Apache JMeter 5.6.3** (JMeter binary itself is auto-downloaded!) |
| **Docker** *(Optional)* | Docker Engine `24+` & Compose `v2` | Only needed for containerized `docker compose` workflows |

### Step-by-Step Local Installation

#### On Windows (PowerShell)
```powershell
# Step 1: Clone the repository
git clone https://github.com/usmanjaved156/API-Shield.git
cd API-Shield

# Step 2: Create and activate an isolated Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Step 3: Install Python packages (FastAPI, Uvicorn, PyJWT, Requests, Pytest, Ruff)
python -m pip install --upgrade pip
pip install -r requirements.txt

# Step 4: Install Node.js packages (Newman + htmlextra reporter)
npm ci

# Step 5 (Optional): Copy environment configuration template
Copy-Item .env.example .env
```

#### On Linux / macOS / WSL (Bash)
```bash
git clone https://github.com/usmanjaved156/API-Shield.git
cd API-Shield

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
npm ci
cp .env.example .env
```

---

## 2. One-Command Unified Quality Gate Walkthrough

You do **not** need to open two terminals or manually start the REST API before running tests. Every runner in `scripts/` uses `scripts/api_server_helper.py` to check `/health`, automatically boot `demo-api` in the background if it isn't running yet, wait for readiness, execute tests, and cleanly shut down the server afterward.

```bash
python scripts/run_quality_gate.py
```

### What Happens Step-by-Step During `run_quality_gate.py`:
1. **API Auto-Boot:** Starts `EuroShield SEPA Core Ledger API` on `http://127.0.0.1:8000` (`--no-server-header`) and polls `GET /health` until `HTTP 200`.
2. **Stage 1 / 4 (Newman Functional & Contract):** Resets sandbox ledger state, executes all **22 requests** & **31 JSON Schema / auth / balance assertions**, and writes `reports/newman/newman-report.html`.
3. **Stage 2 / 4 (Apache JMeter 5.6.3 Load):** Auto-downloads Apache JMeter 5.6.3 into `.tools/` on first run, acquires a shared JWT in `setUp Thread Group`, drives **25 Virtual Users × 10 loops = 1,000 HTTP transactions**, and generates `reports/jmeter/html-dashboard/index.html`.
4. **Stage 3 / 4 (OWASP API Security Top 10):** Executes **12 live security probes** (`SEC-01` through `SEC-12`) and writes `reports/security/security-report.html`.
5. **Stage 4 / 4 (Unified SLA Gate Verdict):** Parses `newman-results.json`, `results.jtl`, and `security-results.json` against `config/sla_thresholds.json`, generates `reports/quality-gate/quality-gate-dashboard.html` + `quality-gate-summary.md`, and exits with `0` (PASS) or `1` (BREACH).

---

## 3. Exploring the EuroShield SEPA Demo REST API Manually

To explore the API interactively in your browser or Postman Desktop:

```bash
# Start the server in the foreground
npm run api:start
# Equivalent Python command:
python -m uvicorn app.main:app --app-dir demo-api --host 127.0.0.1 --port 8000 --no-server-header
```

Then open in your browser:
- **Interactive Swagger UI (OpenAPI 3.1):** `http://127.0.0.1:8000/docs`
- **ReDoc API Reference:** `http://127.0.0.1:8000/redoc`
- **Raw OpenAPI JSON Contract:** `http://127.0.0.1:8000/openapi.json`
- **Health Readiness Probe:** `http://127.0.0.1:8000/health`

### Seeded Sandbox Accounts & Credentials

| Principal | Email | Password | Role | Primary Account | Seeded IBAN | Balance (EUR) |
| :--- | :--- | :--- | :--- | :--- | :--- | ---: |
| **Alice Lindemann** | `customer.alice@euroshield.eu` | `EuroShield!Alice2026` | `customer` | `ACC-DE-1001` | `DE89370400440532013000` | `250,000.00` |
| **Bob Becker** | `customer.bob@euroshield.eu` | `EuroShield!Bob2026` | `customer` | `ACC-DE-1002` | `DE44500105175407324931` | `84,500.00` |
| **Clara Hartmann** | `auditor.admin@euroshield.eu` | `EuroShield!Admin2026` | `admin` | *(All accounts)* | *(N/A — BaFin Auditor)* | *(N/A)* |

### Manual CLI Walkthrough (`curl` / Bash)

```bash
# 1. Authenticate as Alice and extract JWT Bearer token
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/token \
  -H "Content-Type: application/json" \
  -d '{"email":"customer.alice@euroshield.eu","password":"EuroShield!Alice2026"}' \
  | python -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# 2. Query Alice's SEPA account balance
curl -s http://127.0.0.1:8000/api/v1/accounts/ACC-DE-1001 \
  -H "Authorization: Bearer $TOKEN" | python -m json.tool

# 3. Create an idempotent SEPA EUR credit transfer (HTTP 201 Created)
curl -i -X POST http://127.0.0.1:8000/api/v1/transfers \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: manual-demo-key-001" \
  -d '{
    "source_account_id": "ACC-DE-1001",
    "recipient_iban": "DE44500105175407324931",
    "recipient_name": "Bob Becker GmbH",
    "amount": 125.50,
    "currency": "EUR",
    "reference": "Invoice #2026-104"
  }'

# 4. Verify OWASP API1 BOLA protection (Alice querying Bob's account -> HTTP 403 FORBIDDEN_BOLA)
curl -i http://127.0.0.1:8000/api/v1/accounts/ACC-DE-1002 \
  -H "Authorization: Bearer $TOKEN"
```

---

## 4. Layer 1 Manual — Postman Desktop GUI & Newman CLI

### Running Headless via CLI
```bash
python scripts/run_newman.py
# Or against a custom remote / Docker URL:
python scripts/run_newman.py --base-url http://127.0.0.1:8000 --skip-server-spawn
```

### Importing into Postman Desktop GUI
1. Launch **Postman Desktop** → Click **Import**.
2. Drag and drop both files from `postman/`:
   - `postman/API_Shield_Functional_Contract.postman_collection.json`
   - `postman/API_Shield_Local.postman_environment.json`
3. In the top-right Environment selector, activate **`API Shield — Local & CI Sandbox`**.
4. Make sure `npm run api:start` is running locally, then click **Run Collection** to watch all 5 folders and 22 chained requests pass interactively.

---

## 5. Layer 2 Manual — Apache JMeter 5.6.3 Load Testing

### Running Non-GUI Load Tests with Custom Profiles
```bash
# Default CI profile (25 VUs, 5s ramp-up, 10 loops = 1,000 steady-state transactions)
python scripts/run_jmeter.py

# High-concurrency stress test (60 VUs, 10s ramp-up, 25 loops = 6,000 transactions)
python scripts/run_jmeter.py --threads 60 --ramp-up 10 --loops 25
```

### Inspecting the `.jmx` Test Plan in Apache JMeter GUI
*(Only use JMeter GUI for editing/debugging the plan; always execute actual load runs via `scripts/run_jmeter.py` non-GUI mode!)*
```bash
# Windows:
.\.tools\apache-jmeter-5.6.3\bin\jmeter.bat -t jmeter\api_shield_load_test.jmx

# Linux / macOS:
./.tools/apache-jmeter-5.6.3/bin/jmeter -t jmeter/api_shield_load_test.jmx
```

---

## 6. Layer 3 Manual — OWASP API Security Top 10 Scanner

```bash
python security/owasp_api_scanner.py
```

The scanner resets sandbox state via `POST /api/v1/test/reset`, obtains fresh JWTs, uses isolated `X-Client-ID` buckets per rate-limit probe so checks never interfere with one another, and verifies all **12 OWASP API Security Top 10 (2023)** controls (`SEC-01` through `SEC-12`). If any check fails, the script prints detailed remediation guidance and exits with code `1`.

---

## 7. Customizing SLA Thresholds & Running Breach Simulations

### Editing SLA Policy (`config/sla_thresholds.json`)
All pass/fail thresholds are declarative and require zero Python code edits:
```json
{
  "functional": {
    "min_pass_rate_pct": 100.0,
    "max_failed_requests": 0,
    "max_failed_assertions": 0
  },
  "performance": {
    "max_error_rate_pct": 1.0,
    "max_p95_latency_ms": 500.0,
    "max_p99_latency_ms": 850.0,
    "min_throughput_rps": 15.0,
    "min_total_samples": 50
  },
  "security": {
    "max_critical_findings": 0,
    "max_high_findings": 0,
    "max_medium_findings": 0,
    "min_pass_rate_pct": 100.0
  }
}
```

### Chaos / Breach Simulation Walkthrough
You can intentionally inject vulnerabilities or latency spikes to verify that the Quality Gate catches them and exits with code `1`:

| Environment Variable | Effect When Enabled | Layer(s) Triggered |
| :--- | :--- | :--- |
| `SIMULATE_BOLA_VULN=true` | Disables account & transfer ownership checks in `demo-api` | Fails Newman `05.1` (`200` instead of `403`) & OWASP `SEC-01`/`SEC-02` (`CRITICAL`) |
| `SIMULATE_MISSING_HEADERS=true` | Strips `HSTS`, `CSP`, `X-Frame-Options`, and `nosniff` headers | Fails Newman `01.2` & OWASP `SEC-10` (`HIGH`) |
| `SIMULATE_LATENCY_MS=600` | Adds `600 ms` delay to every HTTP request | Fails Newman `01.2` (`< 300ms`) & JMeter SLA (`p95 >= 500ms`) |

---

## 8. Docker Compose Containerized Execution

```bash
# Mode 1: Run only the hardened non-root Demo REST API container on port 8000
docker compose up -d --build demo-api
curl http://127.0.0.1:8000/health

# Mode 2: Run the complete containerized Demo API + Quality Gate runner end-to-end
docker compose --profile gate up --build --abort-on-container-exit
# Generated HTML & Markdown reports are mounted directly into ./reports/ on your host!

# Tear down containers
docker compose --profile gate down
```

---

## 9. Jenkins & GitHub Actions CI/CD Configuration

- **GitHub Actions (`.github/workflows/quality-gate.yml`):**
  - Runs automatically on every `push` and `pull_request` to `main`.
  - To trigger a manual run with custom VUs or breach simulation: open the **Actions** tab on GitHub → **API Shield — Unified Quality Gate Pipeline** → **Run workflow** → customize `jmeter_threads`, `jmeter_loops`, `simulate_bola_vuln`, or `simulate_latency_ms`.
- **Jenkins (`Jenkinsfile`):**
  - Create a **Pipeline** job in Jenkins → Point **Pipeline script from SCM** to this Git repository (`Jenkinsfile`).
  - Ensure the Jenkins agent has `python3`, `node`/`npm`, and `java` (`>= 17`), plus the **HTML Publisher** and **JUnit** plugins installed to render all 4 archived HTML dashboards inside each build page.

---

## 10. Generated Report Artifacts Reference

After running `python scripts/run_quality_gate.py`, inspect these generated files locally in any browser:

| Artifact Path | Format | Contents |
| :--- | :--- | :--- |
| `reports/quality-gate/quality-gate-dashboard.html` | HTML | Unified dark-mode Executive Dashboard across all 3 QA layers |
| `reports/quality-gate/quality-gate-summary.md` | Markdown | CI Step Summary table & per-endpoint JMeter telemetry |
| `reports/quality-gate/quality-gate-verdict.json` | JSON | Machine-readable SLA evaluation verdict & breach array |
| `reports/newman/newman-report.html` | HTML | Interactive `htmlextra` Postman request/response & schema report |
| `reports/newman/newman-junit.xml` | XML | JUnit test report for Jenkins / CI test-result parsers |
| `reports/jmeter/html-dashboard/index.html` | HTML | Official Apache JMeter APDEX, throughput & percentile charts |
| `reports/jmeter/results.jtl` | CSV | Raw per-sample JMeter transaction timestamps & latencies |
| `reports/security/security-report.html` | HTML | Visual OWASP API Security Top 10 control audit matrix |
| `reports/security/security-summary.md` | Markdown | Markdown security summary with observed HTTP evidence |

---

## 11. Troubleshooting & FAQ

- **`Newman CLI not found`:** Run `npm ci` (or `npm install`) in the repository root so `node_modules/.bin/newman` is installed.
- **`Java 17+ runtime is required to execute Apache JMeter`:** Install OpenJDK 17 or 21 (`winget install EclipseAdoptium.Temurin.21.JDK` on Windows, `sudo apt install openjdk-21-jre-headless` on Ubuntu, or `brew install openjdk@21` on macOS) and verify `java -version`.
- **Port `8000` is already in use:** Pass `--base-url http://127.0.0.1:8088` to `python scripts/run_quality_gate.py --base-url http://127.0.0.1:8088` — the helper automatically spawns `demo-api` on port `8088` instead!
- **JMeter `-o` output folder error when running `jmeter` manually:** JMeter requires its `-o` dashboard directory to be empty or non-existent before starting. Use `python scripts/run_jmeter.py`, which cleans stale `.jtl` and `html-dashboard/` directories automatically.
