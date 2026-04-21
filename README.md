# pf-integration-scorecard

Canonical Consumer Integration Scorecard — one-command integration health from 5 published consumer tool outputs.

## What it does

Ingests the published **backtest**, **tuner**, **forensics**, **health-monitor**, and **acceptance-test** artifacts, normalizes their verdicts, and emits one dated scorecard with:

- **Subsystem grades** (A-F) for each tool
- **8 cross-consistency checks** between tools (accuracy, Brier, karma, verdict alignment, SOL policy, freshness, improvement validation, grade gap)
- **Overall readiness verdict**: READY / READY_WITH_CAVEATS / NOT_READY
- **Conflict explanations** and investigation paths for mismatches
- **SHA-256 content hash** for auditability

## One-command rerun

```bash
python3 score_integration.py \
  --backtest  ../pf-consumer-backtest/examples/backtest_report.json \
  --tuner     ../pf-consumer-tuner/examples/tuning_report.json \
  --forensics ../pf-signal-forensics/examples/forensic_report.json \
  --health    ../pf-health-monitor/examples/health_report.json \
  --acceptance ../pf-acceptance-test/examples/acceptance_report.json \
  -o integration_scorecard.json
```

## Verify

```bash
python3 verify_scorecard.py integration_scorecard.json \
  --backtest  ../pf-consumer-backtest/examples/backtest_report.json \
  --tuner     ../pf-consumer-tuner/examples/tuning_report.json \
  --forensics ../pf-signal-forensics/examples/forensic_report.json \
  --health    ../pf-health-monitor/examples/health_report.json \
  --acceptance ../pf-acceptance-test/examples/acceptance_report.json
```

## Test

```bash
python3 -m pytest tests/ -v
```

## Current scorecard (2026-04-21)

| Subsystem | Grade | Score | Tool Verdict |
|-----------|-------|-------|-------------|
| Backtest | C | 0.604 | ADOPT |
| Tuner | A | 0.900 | TUNE |
| Forensics | A | 1.000 | TRACED |
| Health Monitor | B | 0.722 | B |
| Acceptance Test | A | 0.855 | READY |

**Overall: READY — 78.8% (Grade B)**

8 consistency checks: 8 CONSISTENT, 0 CONFLICT

### Cross-consistency checks

| Check | Outcome | Detail |
|-------|---------|--------|
| ACCURACY_CONSISTENCY | CONSISTENT | delta 0.006 within 2% tolerance |
| BRIER_CONSISTENCY | CONSISTENT | delta 0.0004 within 0.5% tolerance |
| KARMA_CONSISTENCY | CONSISTENT | exact match (0.001481) |
| VERDICT_ALIGNMENT | CONSISTENT | all 4 tools signal proceed |
| SOL_POLICY_ALIGNMENT | CONSISTENT | both agree SOL=INVERT |
| PROOF_FRESHNESS_ALIGNMENT | CONSISTENT | delta 0.108 within 25% tolerance |
| TUNER_IMPROVEMENT_VALIDATION | CONSISTENT | ratio 1.04 (80-150% range) |
| HEALTH_ACCEPTANCE_GRADE_GAP | CONSISTENT | B vs A (within 1 level) |

## Source artifacts

- [backtest_report.json](https://github.com/sendoeth/pf-consumer-backtest/blob/main/examples/backtest_report.json) — 8,676 signals, ADOPT verdict
- [tuning_report.json](https://github.com/sendoeth/pf-consumer-tuner/blob/main/examples/tuning_report.json) — 139.8% karma improvement, SOL INVERT
- [forensic_report.json](https://github.com/sendoeth/pf-signal-forensics/blob/main/examples/forensic_report.json) — 100-signal trace, 51 fate changes
- [health_report.json](https://github.com/sendoeth/pf-health-monitor/blob/main/examples/health_report.json) — Grade B, 72.2%
- [acceptance_report.json](https://github.com/sendoeth/pf-acceptance-test/blob/main/examples/acceptance_report.json) — READY, 85.5%

## File inventory

| File | Description |
|------|-------------|
| `integration_scorecard_schema.json` | JSON Schema (draft 2020-12) field contract |
| `score_integration.py` | Zero-dependency scorecard generator |
| `verify_scorecard.py` | Zero-trust verifier (197 checks, 21 categories) |
| `tests/test_scorecard.py` | 123 tests across 17 test classes |
| `examples/integration_scorecard.json` | Dated scorecard from real artifacts |

## Zero dependencies

All files use Python 3 stdlib only. No pip install required.
