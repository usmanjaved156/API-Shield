# Contributing to API Shield

Thank you for your interest in contributing to **API Shield**! This repository serves as a reproducible DevSecOps & Quality Engineering reference pipeline for automated REST API Functional Contract, Concurrent Load Performance, and OWASP API Security Top 10 quality gates.

## Development Workflow

1. **Fork & Clone**
   ```bash
   git clone https://github.com/<your-username>/API-Shield.git
   cd API-Shield
   git checkout -b feat/your-improvement
   ```

2. **Install Toolchain**
   - Python `>= 3.11`
   - Node.js `>= 20.0.0` (for headless Newman + `htmlextra`)
   - Java `>= 17` (for Apache JMeter 5.6.3 — automatically provisioned on first run)
   ```bash
   python -m venv .venv
   # Linux / macOS:
   source .venv/bin/activate
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1

   pip install -r requirements.txt
   npm ci
   ```

3. **Quality Verification Before Submitting a PR**
   Every pull request must pass static analysis, unit/breach tests, and the full 3-layer Unified Quality Gate:
   ```bash
   python -m ruff check demo-api security scripts
   python -m pytest -v
   python scripts/run_quality_gate.py
   ```

4. **Commit Conventions**
   Please follow [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat(security): add OWASP API6 business flow check`
   - `feat(jmeter): add spike load profile`
   - `fix(sla): handle empty JTL edge case`
   - `docs(readme): clarify Docker Compose gate profile`

## Code of Conduct

All contributors are expected to uphold our [Code of Conduct](./CODE_OF_CONDUCT.md).
