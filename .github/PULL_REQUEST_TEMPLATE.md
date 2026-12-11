## Summary
Describe what this Pull Request adds or fixes.

## Verification Checklist
- [ ] `python -m ruff check demo-api security scripts` passes with zero warnings
- [ ] `python -m pytest -v` passes (including positive and negative SLA breach tests)
- [ ] `python scripts/run_quality_gate.py` completes with `QUALITY GATE PASSED` (`exit code 0`)
- [ ] Documentation updated if CLI flags, endpoints, or SLA thresholds changed
