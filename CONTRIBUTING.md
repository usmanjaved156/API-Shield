# Contributing to API Shield

Thank you for your interest in contributing to **API Shield**! Whether you want to add new OWASP API Security Top 10 probes, expand SEPA fintech contract schemas, contribute new Apache JMeter load profiles, or improve CI/CD integrations, this guide walks you through everything step-by-step.

---

## 1. Ground Rules & Ethical Security Policy

- Follow our [Code of Conduct](./CODE_OF_CONDUCT.md) in all issues, reviews, and discussions.
- **Authorized Targets Only:** All security probes in `security/owasp_api_scanner.py` must be **non-destructive sanity checks** designed for the local self-contained `demo-api/` sandbox or systems you are explicitly authorized to test. Never commit real credentials, private keys, destructive payloads, or external callback URLs.
- **Deterministic & Offline-Ready:** Every test added to API Shield must run reliably offline against `demo-api/` without depending on external public internet APIs.

---

## 2. Step-by-Step Local Development Setup

**Prerequisites:** Python `>= 3.11`, Node.js `>= 20`, Java `>= 17`, and Git.

```bash
# 1. Fork the repository on GitHub, then clone your fork
git clone https://github.com/<your-username>/API-Shield.git
cd API-Shield

# 2. Create a feature branch
git checkout -b feat/your-feature-name

# 3. Create & activate a Python virtual environment
python -m venv .venv
# Linux / macOS / WSL:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

# 4. Install Python & Node.js dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
npm ci
```

---

## 3. Architecture & Module Conventions

| Directory / File | Responsibility | Contribution Rules |
| :--- | :--- | :--- |
| `demo-api/app/` | FastAPI EuroShield SEPA Core Ledger SUT | Use strict Pydantic v2 models (`ConfigDict(extra="forbid")`), thread-safe `STORE` locks, and sanitized `ErrorDetailResponse` JSON errors |
| `postman/` | Postman Collection v2.1 & Environment JSON | Group requests into numbered folders (`01`..`05`), validate schemas via `pm.response.to.have.jsonSchema(...)`, and avoid hardcoded hostnames (always use `{{base_url}}`) |
| `jmeter/` | Parameterized Apache JMeter 5.6.3 `.jmx` plans | Parameterize host, port, threads, ramp-up, and loops using `${__P(name,default)}` so CI can override values cleanly |
| `security/` | OWASP API Security Top 10 (2023) Python auditor | Isolate rate-limit probes with unique `X-Client-ID` headers, map each check to an official `APIx:2023` category, and include actionable `remediation` text |
| `config/sla_thresholds.json` | Declarative pass/fail SLA policy | Keep policy thresholds declarative in JSON rather than hardcoding magic numbers in Python |
| `scripts/evaluate_sla.py` | Unified SLA Gate Evaluator & HTML/MD Builder | Every new SLA threshold must be covered by both a **PASS** test and a **BREACH (`overall_passed == False`)** test in `scripts/tests/test_evaluate_sla.py` |

---

## 4. Contributor Cookbook — How to Extend API Shield

### Recipe A: Adding a New OWASP API Security Check (`SEC-13`)
1. Open `security/owasp_api_scanner.py` and add a new method `_check_13_<control_name>(self, ...)` on `OwaspApiScanner`.
2. Append a `SecurityCheckResult` instance to `self.results` with `check_id="SEC-13"`, `owasp_id="API6:2023"` (or relevant category), `severity`, `expected`, `observed`, and `remediation`.
3. Register `self._check_13_...()` inside `OwaspApiScanner.run_all()`.
4. Run `python security/owasp_api_scanner.py` and confirm `13/13 (100.0%)` pass!

### Recipe B: Adding a New SEPA Endpoint & Postman Contract Assertion
1. Define request/response Pydantic v2 schemas in `demo-api/app/models.py` with `extra="forbid"`.
2. Implement the route in `demo-api/app/main.py` and add a `pytest` test in `demo-api/tests/test_demo_api.py`.
3. Add positive and negative requests (with JSON Schema Draft-07 assertions) to `postman/API_Shield_Functional_Contract.postman_collection.json`.
4. Verify with `python scripts/run_newman.py`.

### Recipe C: Adding a New SLA Gate Metric
1. Add the threshold key to `config/sla_thresholds.json`.
2. Parse and evaluate the threshold in `scripts/evaluate_sla.py` (appending a descriptive message to `breaches` when violated).
3. Add unit tests for both passing and breaching inputs in `scripts/tests/test_evaluate_sla.py`.

---

## 5. Pre-Pull-Request Quality Gate Checklist

Before pushing your branch and opening a Pull Request, run all three verification commands locally (these mirror our GitHub Actions CI pipeline):

```bash
# 1. Static code linting & import ordering (must report 0 errors)
python -m ruff check demo-api security scripts

# 2. FastAPI unit tests + SLA Gate pass/breach unit tests
python -m pytest -v

# 3. Full 4-stage Unified Quality Gate (Newman + JMeter 5.6.3 + OWASP + SLA Verdict)
python scripts/run_quality_gate.py
```

---

## 6. Commit Messages & Pull Request Process

1. Use [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat(security): add OWASP API6 automated transfer velocity probe`
   - `feat(jmeter): add spike-load thread group profile`
   - `fix(demo-api): tighten IBAN country-code validation`
   - `docs(manual): add Kubernetes Helm runner example`
2. Push your branch (`git push origin feat/your-feature-name`) and open a Pull Request against `main` using our Pull Request template.
3. High-impact ideas for your first contribution can be found in the **Future Roadmap & What Can Be Improved** section of [README.md](./README.md#8-future-roadmap--what-can-be-improved).
