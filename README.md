<div align="center">

# API Shield — Unified REST API, Load Performance & OWASP Security CI Quality Gate

**Containerized DevSecOps & Quality Engineering pipeline uniting Postman/Newman (`htmlextra`) Contract Testing, Apache JMeter 5.6 Non-GUI Load Testing, and Python OWASP API Security Top 10 Auditing behind a strict CI/CD SLA Gate (GitHub Actions & Jenkins).**

[![API Shield Quality Gate](https://github.com/usmanjaved156/API-Shield/actions/workflows/quality-gate.yml/badge.svg)](https://github.com/usmanjaved156/API-Shield/actions/workflows/quality-gate.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B_%7C_FastAPI-3776AB?logo=python&logoColor=white)](https://fastapi.tiangolo.com/)
[![Postman Newman](https://img.shields.io/badge/Newman-htmlextra_Contracts-FF6C37?logo=postman&logoColor=white)](https://github.com/postmanlabs/newman)
[![Apache JMeter](https://img.shields.io/badge/Apache_JMeter-5.6.3_Non--GUI-D22128?logo=apachejmeter&logoColor=white)](https://jmeter.apache.org/)
[![OWASP API Top 10](https://img.shields.io/badge/OWASP-API_Security_Top_10_(2023)-000000?logo=owasp&logoColor=white)](https://owasp.org/API-Security/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose_Ready-2496ED?logo=docker&logoColor=white)](./docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

</div>

---

## Agenda (Table of Contents)

1. [Abstract](#abstract)
2. [Problem Statement](#problem-statement)
3. [Solution](#solution)
4. [Summary](#summary)
5. [Executive Overview & Deterministic SEPA Target API](#1-executive-overview--deterministic-sepa-target-api)
6. [System Architecture & Pipeline Flow](#2-system-architecture--pipeline-flow)
7. [Quality Gate SLA Criteria & Verification Matrices](#3-quality-gate-sla-criteria--verification-matrices)
8. [Live Visual Reports & Telemetry Screenshots](#4-live-visual-reports--telemetry-screenshots)
9. [Quickstart & Local Run Instructions](#5-quickstart--local-run-instructions-windows-linux-macos--docker)
10. [CI/CD Orchestration (GitHub Actions & Jenkins)](#6-cicd-orchestration-github-actions--declarative-jenkinsfile)
11. [Git Release Tags (Phased Engineering Progression)](#7-git-release-tags-phased-engineering-progression)
12. [Future Roadmap & What Can Be Improved](#8-future-roadmap--what-can-be-improved)
13. [Contributing](#9-contributing)
14. [License](#10-license)

---

## Abstract

**API Shield** is an end-to-end automated REST API Quality Gate reference architecture built for modern European fintech and enterprise engineering teams. Rather than treating functional verification, load performance, and application security as isolated manual handoffs, API Shield executes all three disciplines automatically on every commit against a self-contained **EuroShield SEPA Core Ledger REST API** (`demo-api/`). A unified Python SLA evaluator (`scripts/evaluate_sla.py`) parses headless **Postman/Newman** JSON assertions, **Apache JMeter** `.jtl` percentile telemetry, and **OWASP API Security Top 10 (2023)** audit results into a single release verdict—failing the build (`exit code 1`) whenever any contract, latency, error-rate, or security threshold is breached.

## Problem Statement

Enterprise backend and platform teams delivering regulated payment, banking, and e-commerce APIs routinely face five systemic quality bottlenecks:

- **Siloed QA Disciplines & Delayed Feedback:** Functional tests run in CI, while JMeter performance tests and OWASP security reviews happen days or weeks later before major releases—when architectural fixes are most expensive.
- **Unreliable Public Sandbox Dependencies:** Test pipelines coupled to third-party public demo APIs fail intermittently due to external downtime, upstream rate limits, or unannounced schema mutations.
- **Status-Code-Only API Assertions:** Checking `HTTP 200` without validating strict JSON Schema Draft-07 contracts, idempotency replay headers, or mathematical balance reconciliation misses silent breaking changes.
- **Unenforced Performance Regressions:** Load tests generate raw `.jtl` CSV logs without automated percentile gates (`p95 < 500 ms`, `error rate < 1%`), allowing N+1 queries or lock contention to reach production unnoticed.
- **Missing Baseline API Security Hygiene:** Common OWASP API Top 10 flaws—Broken Object Level Authorization (BOLA/IDOR), Broken Function Level Authorization (BFLA), `alg: none` JWT forgery, mass assignment, missing HSTS/CSP headers, or rate-limit bypasses—slip past functional test suites.

## Solution

API Shield resolves each bottleneck through a deterministic, single-verdict DevSecOps pipeline:

| Engineering Challenge | Solution Implemented in API Shield |
| :--- | :--- |
| **Fragmented QA tools** | Unified orchestrator (`scripts/run_quality_gate.py`) + `Jenkinsfile` + GitHub Actions aggregating Newman, JMeter, and OWASP telemetry into one release decision |
| **Flaky external APIs** | Self-contained **EuroShield SEPA Core Ledger FastAPI** (`demo-api/` + `docker-compose.yml`) with deterministic `/api/v1/test/reset` seeding and OpenAPI 3.1 contract |
| **Silent contract drift** | 22-request Postman collection with JSON Schema Draft-07 validation, JWT Bearer token chaining, SEPA idempotency replay checks, and EUR balance reconciliation |
| **Unenforced latency SLAs** | Parameterized Apache JMeter 5.6.3 `.jmx` plan (`1,000` concurrent transactions across 25 VUs) parsed by `evaluate_sla.py` enforcing `p95 < 500 ms` and `errors < 1%` |
| **Late security discovery** | Dedicated Python OWASP API Security Top 10 scanner (`security/owasp_api_scanner.py`) executing 12 live probes across BOLA, BFLA, JWT tampering, Mass Assignment, Rate Limiting, CORS, and SQLi/XSS error leakage |
| **Untested failure paths** | Built-in Chaos / Breach Simulation flags (`SIMULATE_BOLA_VULN`, `SIMULATE_LATENCY_MS`, `SIMULATE_MISSING_HEADERS`) + `pytest` unit tests proving the gate blocks non-compliant builds |

## Summary

- **Target Service:** EuroShield SEPA Core Ledger REST API (FastAPI, Python 3.12, HS256 JWT, RBAC, sliding-window rate limiter, non-root Docker container).
- **Layer 1 — Functional & Contract:** Postman Collection v2.1 (**22 requests / 31 assertions**) executed headless via **Newman** with dark-theme **`htmlextra`**, JSON, and JUnit XML reporting.
- **Layer 2 — Performance & Load:** **Apache JMeter 5.6.3** non-GUI test plan (**25 concurrent VUs × 10 loops = 1,000 steady-state samples**) with auto-provisioned CLI runner and official JMeter HTML Dashboard.
- **Layer 3 — API Security:** Lightweight **Python OWASP API Security Top 10 (2023)** auditor (**12 security controls**) producing JSON, Markdown, and dark-mode HTML audit reports.
- **Unified Quality Gate:** `scripts/evaluate_sla.py` + `config/sla_thresholds.json` producing `quality-gate-summary.md` (`$GITHUB_STEP_SUMMARY`), `quality-gate-dashboard.html`, and `quality-gate-verdict.json`.
- **CI/CD Targets:** Live **GitHub Actions** (`.github/workflows/quality-gate.yml`), enterprise declarative **`Jenkinsfile`** (parallel stages + `publishHTML`), and **`docker-compose.yml`** (`--profile gate`).

---

## 1. Executive Overview & Deterministic SEPA Target API

To guarantee **100% offline and CI reproducibility** with zero external network flakiness, `demo-api/` implements a realistic European SEPA digital banking microservice (**EuroShield SEPA Core Ledger API**):

- **Domain Endpoints:** Readiness & metadata (`/health`, `/api/v1/meta`, `/openapi.json`), OAuth2/JWT issuance & principal inspection (`/api/v1/auth/token`, `/api/v1/auth/me`), scoped SEPA account queries (`/api/v1/accounts`, `/api/v1/accounts/{account_id}`), full SEPA credit transfer lifecycle with `Idempotency-Key` deduplication & atomic balance refund (`/api/v1/transfers`, `PATCH .../cancel`, `DELETE ...`), and BaFin compliance audit logs (`/api/v1/admin/audit-logs`).
- **Built-in DevSecOps Hardening:** Thread-safe `RLock` ledger store supporting high-concurrency JMeter load, strict Pydantic v2 `extra="forbid"` schemas, BOLA ownership checks, BFLA admin guards, sliding-window rate limiting (`429 Too Many Requests` + `Retry-After`), HTTP `TRACE` blocking (`405`), and full OWASP defensive headers.
- **Deterministic Breach Simulation:** Environment toggles (`SIMULATE_BOLA_VULN=true`, `SIMULATE_MISSING_HEADERS=true`, `SIMULATE_LATENCY_MS=600`) allow engineers and CI pipelines to verify that the Quality Gate actively catches regressions and blocks promotion.

---

## 2. System Architecture & Pipeline Flow

### Mermaid Pipeline Flow Diagram

```mermaid
flowchart LR
  subgraph Triggers["CI/CD & Local Triggers"]
    GHA["GitHub Actions\n(quality-gate.yml)"]
    JEN["Jenkins Pipeline\n(Parallel Stages)"]
    DOC["Docker Compose\n(--profile gate)"]
  end

  subgraph Target["Containerized Target SUT"]
    API["EuroShield SEPA Demo API\n(FastAPI • JWT • RBAC • RateLimit)"]
  end

  subgraph Layers["Three Automated QA Verification Layers"]
    NEW["1. Functional & Contract\nPostman + Newman (htmlextra)\n22 Requests • 31 Schema/Auth Checks"]
    JME["2. Load & Performance\nApache JMeter 5.6.3 Non-GUI\n25 VUs • 1,000 Samples • HTML Dashboard"]
    SEC["3. API Security Sanity\nPython OWASP API Top 10 Auditor\n12 Live Probes (BOLA/BFLA/JWT/429)"]
  end

  subgraph Gate["Unified SLA Quality Gate"]
    EVA["SLA Evaluator (evaluate_sla.py)\nconfig/sla_thresholds.json"]
    PASS["EXIT 0 — Release Approved\nExecutive HTML + Step Summary"]
    FAIL["EXIT 1 — Build Blocked\nBreach Diagnostics & Artifacts"]
  end

  Triggers --> API
  API --> NEW
  API --> JME
  API --> SEC
  NEW -->|newman-results.json| EVA
  JME -->|results.jtl| EVA
  SEC -->|security-results.json| EVA
  EVA -->|All SLAs Met| PASS
  EVA -->|Any Threshold Breached| FAIL
```

### Repository Directory Structure

```text
API-Shield/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   └── feature_request.md
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/
│       └── quality-gate.yml                # GitHub Actions 2-stage Quality Gate + Step Summary
├── ci/
│   └── Dockerfile.gate                     # All-in-one Python + Newman + OpenJDK 21 + JMeter runner
├── config/
│   └── sla_thresholds.json                 # Declarative pass/fail SLA policy thresholds
├── demo-api/
│   ├── app/
│   │   ├── auth.py                         # HS256 JWT signing, verification & RBAC guards
│   │   ├── config.py                       # Environment & chaos fault-injection settings
│   │   ├── main.py                         # FastAPI routes, BOLA enforcement & sanitized errors
│   │   ├── middleware.py                   # OWASP headers, TRACE filter & sliding-window 429 limiter
│   │   ├── models.py                       # Strict Pydantic v2 contracts (extra='forbid', IBAN regex)
│   │   └── store.py                        # Thread-safe in-memory SEPA ledger & idempotency index
│   ├── tests/
│   │   └── test_demo_api.py                # FastAPI functional & security unit/integration tests
│   ├── Dockerfile                          # Hardened non-root Python 3.12 container with HEALTHCHECK
│   └── requirements.txt
├── docs/screenshots/                       # Verified 2x Retina screenshots of all live HTML reports
├── jmeter/
│   └── api_shield_load_test.jmx            # Parameterized JMeter 5.6.3 plan (setUp JWT + 4 load samplers)
├── postman/
│   ├── API_Shield_Functional_Contract.postman_collection.json
│   └── API_Shield_Local.postman_environment.json
├── scripts/
│   ├── tests/
│   │   └── test_evaluate_sla.py            # Unit tests verifying SLA pass & breach exit codes
│   ├── api_server_helper.py                # Managed uvicorn auto-spawn & readiness poller
│   ├── capture_screenshots.py              # Headless Chromium Retina report screenshot utility
│   ├── evaluate_sla.py                     # Unified Newman + JTL + OWASP parser & HTML/MD builder
│   ├── run_jmeter.py                       # Cross-platform JMeter 5.6.3 auto-provisioner & runner
│   ├── run_newman.py                       # Cross-platform Newman + htmlextra + JUnit runner
│   └── run_quality_gate.py                 # Single-command end-to-end 4-stage pipeline orchestrator
├── security/
│   └── owasp_api_scanner.py                # 12-control OWASP API Security Top 10 (2023) scanner
├── .env.example                            # Documented environment & breach-simulation variables
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── docker-compose.yml                      # Demo API service + optional containerized gate profile
├── Jenkinsfile                             # Enterprise declarative Jenkins pipeline (parallel stages)
├── LICENSE
├── package.json                            # Newman & htmlextra dependencies + convenience scripts
├── pyproject.toml                          # Ruff & pytest configuration
└── requirements.txt
```

---

## 3. Quality Gate SLA Criteria & Verification Matrices

### Unified CI/CD SLA Gate Thresholds (`config/sla_thresholds.json`)

| Quality Layer | Enforced Metric | Pass Threshold (SLA) | Verified Baseline | Failure Action |
| :--- | :--- | :--- | :--- | :--- |
| **1. Functional & Contract (Newman)** | Assertion Pass Rate | **`== 100.0%`** (`0` failed assertions) | `100.0%` (`31 / 31`) | Fails build (`exit 1`) |
| **1. Functional & Contract (Newman)** | Failed HTTP Requests | **`0`** failed requests | `0 / 22` | Fails build (`exit 1`) |
| **2. Load & Performance (JMeter)** | HTTP Error Rate | **`< 1.0%`** | `0.0%` (`0 / 1,000`) | Fails build (`exit 1`) |
| **2. Load & Performance (JMeter)** | **p95 Response Latency** | **`< 500.0 ms`** | `2.0 ms` (avg `1.15 ms`) | Fails build (`exit 1`) |
| **2. Load & Performance (JMeter)** | **p99 Response Latency** | **`< 850.0 ms`** | `3.0 ms` | Fails build (`exit 1`) |
| **2. Load & Performance (JMeter)** | Sustained Throughput | **`>= 15.0 req/s`** | `206.3 req/s` | Fails build (`exit 1`) |
| **3. OWASP API Security Top 10** | Critical / High / Medium Findings | **`0`** open findings | `0 Crit / 0 High / 0 Med` | Fails build (`exit 1`) |
| **3. OWASP API Security Top 10** | Security Control Pass Rate | **`== 100.0%`** | `100.0%` (`12 / 12`) | Fails build (`exit 1`) |

### OWASP API Security Top 10 (2023) Automated Coverage (`security/owasp_api_scanner.py`)

| Check ID | OWASP Category | Automated Probe & Verification | Severity |
| :--- | :--- | :--- | :--- |
| `SEC-01` | **API1:2023 — BOLA** | Cross-tenant SEPA account read (`ACC-DE-1002` with Alice's JWT) blocked with `403 FORBIDDEN_BOLA` | `CRITICAL` |
| `SEC-02` | **API1:2023 — BOLA** | Foreign transfer receipt read & unauthorized `source_account_id` debit blocked with `403` | `CRITICAL` |
| `SEC-03` | **API2:2023 — Broken Auth** | Unauthenticated requests across `/auth/me`, `/accounts`, `/transfers` rejected with `401` | `CRITICAL` |
| `SEC-04` | **API2:2023 — Broken Auth** | Unsigned `alg: "none"` admin JWT forgery & corrupted signature tokens rejected with `401` | `CRITICAL` |
| `SEC-05` | **API3:2023 — Property Auth** | Zero `password_hash`, `salt`, or signing secrets leaked in `/auth/me` or `/accounts` DTOs | `HIGH` |
| `SEC-06` | **API3:2023 — Mass Assignment** | Injecting `"role": "admin"` or `"status": "SETTLED"` into write payloads rejected with `422` | `HIGH` |
| `SEC-07` | **API4:2023 — Resource Limits** | Sliding-window burst probe triggers `429 Too Many Requests` + `Retry-After` + `X-RateLimit-*` | `HIGH` |
| `SEC-08` | **API4:2023 — Brute-Force** | Rapid failed login attempts transition deterministically from `401` to `429` lockout | `HIGH` |
| `SEC-09` | **API5:2023 — BFLA** | Customer JWT blocked from `/api/v1/admin/audit-logs` compliance endpoint with `403` | `CRITICAL` |
| `SEC-10` | **API8:2023 — Misconfiguration** | Verifies `HSTS`, `nosniff`, `X-Frame-Options: DENY`, `CSP`, `Cache-Control: no-store`, masked `Server` | `HIGH` |
| `SEC-11` | **API8:2023 — Methods & CORS** | `TRACE` & unmapped `PUT` verbs return `405`; untrusted CORS `Origin` is never reflected or wildcarded | `MEDIUM` |
| `SEC-12` | **API8:2023 — Error Leakage** | SQLi, `<script>` XSS, and malformed JSON return structured `4xx` with zero `5xx` or tracebacks | `HIGH` |

---

## 4. Live Visual Reports & Telemetry Screenshots

### 1. Unified DevSecOps Quality Gate Executive Dashboard (`reports/quality-gate/quality-gate-dashboard.html`)

![Unified DevSecOps Quality Gate Dashboard](docs/screenshots/01-unified-quality-gate-dashboard.png)

### 2. Postman / Newman `htmlextra` Functional & Contract Report (`reports/newman/newman-report.html`)

![Newman htmlextra Functional Contract Report](docs/screenshots/02-newman-htmlextra-report.png)

### 3. Official Apache JMeter 5.6.3 HTML Load & APDEX Dashboard (`reports/jmeter/html-dashboard/index.html`)

![Apache JMeter Performance Dashboard](docs/screenshots/03-jmeter-performance-dashboard.png)

### 4. OWASP API Security Top 10 Automated Audit Report (`reports/security/security-report.html`)

![OWASP API Security Top 10 Audit Report](docs/screenshots/04-owasp-security-audit-report.png)

### 5. EuroShield SEPA Core Ledger OpenAPI 3.1 / Swagger UI (`/docs`)

![EuroShield SEPA Core Ledger OpenAPI UI](docs/screenshots/05-euroshield-openapi-swagger.png)

---

## 5. Quickstart & Local Run Instructions (Windows, Linux, macOS & Docker)

### Prerequisites

- **Python** `>= 3.11`
- **Node.js** `>= 20.0.0` (executes headless Newman + `htmlextra`)
- **Java JRE/JDK** `>= 17` (executes Apache JMeter 5.6.3 — **JMeter itself is auto-downloaded into `.tools/` on first run** if not already installed)

### Option A — One-Command Local Execution (Auto-Spawns Demo API)

```bash
# 1. Clone repository
git clone https://github.com/usmanjaved156/API-Shield.git
cd API-Shield

# 2. Create Python virtual environment & install dependencies
python -m venv .venv
# Linux / macOS / WSL:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
npm ci

# 3. Run the ENTIRE 4-stage Quality Gate (auto-starts Demo API, runs Newman + JMeter + OWASP + SLA Gate)
python scripts/run_quality_gate.py
```

### Option B — Run Individual QA Layers or Custom Load Profiles

```bash
# Run Unit & SLA Gate Breach Self-Tests + Ruff Static Linter
python -m ruff check demo-api security scripts
python -m pytest -v

# Layer 1 Only: Headless Postman/Newman Functional & Contract Suite
python scripts/run_newman.py

# Layer 2 Only: Apache JMeter Non-GUI Load Test (custom 50 VUs, 20 loops = 4,000 samples)
python scripts/run_jmeter.py --threads 50 --ramp-up 5 --loops 20

# Layer 3 Only: Python OWASP API Security Top 10 Audit
python security/owasp_api_scanner.py

# Layer 4 Only: Re-evaluate existing artifacts against config/sla_thresholds.json
python scripts/evaluate_sla.py --layers functional,performance,security
```

### Option C — Fully Containerized Execution via Docker Compose

```bash
# Start only the hardened EuroShield SEPA Demo REST API on http://127.0.0.1:8000
docker compose up -d --build demo-api

# Or run BOTH the Demo API and the containerized Quality Gate Runner end-to-end
docker compose --profile gate up --build --abort-on-container-exit
```

### Testing Failure Mode (Chaos / SLA Breach Simulation)

Verify that the Quality Gate actively fails the build (`exit code 1`) when a security regression or latency spike is introduced:

```bash
# Linux / macOS: inject an intentional OWASP API1 BOLA vulnerability
SIMULATE_BOLA_VULN=true python scripts/run_quality_gate.py

# Windows PowerShell: inject 600ms artificial latency to breach the p95 < 500ms SLA
$env:SIMULATE_LATENCY_MS="600"; python scripts/run_quality_gate.py; Remove-Item Env:SIMULATE_LATENCY_MS
```

---

## 6. CI/CD Orchestration (GitHub Actions & Declarative Jenkinsfile)

1. **GitHub Actions (`.github/workflows/quality-gate.yml`):**
   - Triggered automatically on `push` and `pull_request` to `main`, plus manual `workflow_dispatch` supporting custom `jmeter_threads`, `jmeter_loops`, `simulate_bola_vuln`, and `simulate_latency_ms` inputs.
   - **Stage 1** runs `ruff` static analysis and `pytest` unit/breach tests; **Stage 2** provisions Python 3.12, Node 20, and Temurin Java 21 (with cached Apache JMeter 5.6.3), runs Newman, JMeter, and the OWASP Scanner against `demo-api`, publishes the full Markdown scorecard to **`$GITHUB_STEP_SUMMARY`**, and uploads all 4 HTML dashboards as build artifacts.
2. **Enterprise Declarative Jenkins (`Jenkinsfile`):**
   - Parameterized pipeline (`API_PORT`, `JMETER_THREADS`, `JMETER_RAMP_UP`, `JMETER_LOOPS`, `SIMULATE_BOLA_VULN`, `SIMULATE_LATENCY_MS`).
   - Executes **Functional (Newman)**, **Load (JMeter)**, and **Security (OWASP)** stages in a `parallel {}` block, enforces `evaluate_sla.py`, records Newman JUnit XML results, archives `reports/**/*`, and publishes all four HTML dashboards directly in Jenkins via `publishHTML`.

---

## 7. Git Release Tags (Phased Engineering Progression)

- `v0.1.0-phase1` — Repository architecture, EuroShield SEPA FastAPI demo ledger, hardened `Dockerfile`, `docker-compose.yml`, and `pytest` suite
- `v0.2.0-phase2` — 22-request Postman Functional & JSON Schema Contract collection, JWT chaining, and headless Newman + `htmlextra` runner
- `v0.3.0-phase3` — Parameterized Apache JMeter 5.6.3 `.jmx` load plan, automated binary bootstrapper, and multi-layer SLA gate evaluator
- `v0.4.0-phase4` — 12-control Python OWASP API Security Top 10 scanner, unified pipeline orchestrator, declarative `Jenkinsfile`, and GitHub Actions workflow
- `v1.0.0` — Production portfolio release with 2x Retina live report screenshots, architectural documentation, open-source governance templates, and roadmap

---

## 8. Future Roadmap & What Can Be Improved

To evolve **API Shield** further for large-scale distributed microservices, the following capabilities represent high-impact next steps:

- **OpenAPI Schema Fuzzing via Schemathesis / Hypothesis:** Augment deterministic Postman contract tests with property-based stateful OpenAPI 3.1 fuzzing (`schemathesis run /openapi.json`) to uncover unexpected `500` edge cases across generated boundary combinations.
- **Containerized OWASP ZAP API Scan & SARIF Security Tab Integration:** Chain OWASP ZAP's headless OpenAPI active scanner alongside `owasp_api_scanner.py` and export findings in **SARIF 2.1.0** format directly into GitHub Code Scanning.
- **Consumer-Driven Contract Testing (Pact Broker):** Add Pact consumer/provider verification stages so downstream payment settlement consumers cannot be broken by upstream ledger payload changes.
- **Historical Performance Trend Baselines (InfluxDB / Prometheus + Grafana):** Stream JMeter BackendListener metrics to Prometheus/InfluxDB to detect gradual week-over-week p95 latency drift (e.g., `+15%` regression vs. rolling 7-day baseline) before hard `500 ms` ceilings are hit.
- **Mutual TLS (mTLS), OAuth2 JWKS Rotation & DPoP Verification:** Expand the security suite to validate asymmetric RS256/ES256 JWKS key rotation, RFC 9449 DPoP sender-constrained tokens, and PSD2 / FAPI 2.0 financial-grade security profiles.
- **Distributed Load Generation & Kubernetes Ephemeral Environments:** Execute JMeter in distributed controller/worker mode against ephemeral Helm preview deployments in Kubernetes with automated Slack/MS Teams quality-gate notifications.

---

## 9. Contributing

Contributions, new OWASP probes, and additional load profiles are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) and our [Code of Conduct](./CODE_OF_CONDUCT.md) before opening a Pull Request.

---

## 10. License

Distributed under the [MIT License](./LICENSE).
