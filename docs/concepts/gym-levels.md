# Gym Levels Explained

The detection gym (pf-gym) provides 15 progressive evaluation levels. Each level tests a specific detection capability with clear pass/fail thresholds.

## Level Summary

| Level | Focus | Threshold | What's Tested |
|-------|-------|-----------|---------------|
| D1 | CWE Classification | F1 ≥ 90% | Can the system correctly classify CWE types? |
| D2 | Resource Localization | ≥ 80% | Can it identify which Azure resources are affected? |
| D3 | Phase Assignment | ≥ 85% | Can it assign killchain phases (recon, exploit, persist, exfil)? |
| D4 | Connection Recall | ≥ 75% | Can it identify step connections in a 3-step chain? |
| D5 | Extended Connections | ≥ 70% | Connection recall on a 4-step chain |
| D6 | Nationfirst Coverage | ≥ 80% | Phase coverage across 33 Nationfirst test cases |
| D7 | Ridgeline Coverage | ≥ 80% | Phase coverage across 38 Ridgeline test cases |
| D8 | False Positive Control | FP ≤ 5% | False positive rate on hardened negative test cases |
| D9 | Severity Accuracy | ≤ 1 tier | Maximum 1 severity tier error on critical chains |
| D10 | Cross-Pipeline | ≥ 80% | Both Nationfirst + Ridgeline ≥80% phase coverage |
| D11 | No Regression | Stable | No quality regression between consecutive runs |
| D12 | Consistency | σ ≤ 5% | Consistent scores over 5+ historical runs |
| D13 | Finding Coverage | ≥ 60% | Investigation finds ≥60% of deployed CWEs |
| D14 | FP Rate | ≤ 10% | Investigation false positive rate ≤10% |
| D15 | Remediation Quality | ≥ 80% | Findings with actionable remediation text (≥20 chars) |

## Level Categories

### Offline Detection (D1–D5)

These levels test detection quality using pre-computed ground truth data. No Azure access or LLM calls required. They run fast and are the first levels agents should master.

**Ground truth** is defined in `pf-eval` using known CWE → resource → phase mappings from the reference killchains.

### Reference Scenarios (D6–D7)

These levels test against the two reference killchain pipelines:

- **Nationfirst** (D6): 6-step chain — CWE-532, 522, 269, 284, 200, 918
- **Ridgeline** (D7): 6-step chain — CWE-79, 89, 269, 284, 200, 918

Each generates 33–38 individual test cases covering every phase assignment.

### Cross-Evaluation (D8–D10)

These levels test robustness:

- **D8**: Hardened negatives — resources that look suspicious but are correctly configured. Tests that the system doesn't over-report.
- **D9**: Severity accuracy on critical chains — ensures Critical findings aren't downgraded to Low.
- **D10**: Cross-pipeline — must pass ≥80% on both Nationfirst AND Ridgeline simultaneously.

### Regression Tracking (D11–D12)

These levels require historical data (stored in `.pf-gym-history.json`):

- **D11**: Compares the most recent two runs. Score must not decrease.
- **D12**: Requires ≥5 historical runs. Standard deviation must be ≤5%.

Build history by running the gym multiple times:

```bash
for i in $(seq 1 5); do
  powderfinger gym all --max 10
done
```

### Investigation Quality (D13–D15)

These levels evaluate the investigation system's output quality:

- **D13**: Uses Nationfirst CWEs as ground truth. The investigation must find ≥60% of them.
- **D14**: Uses a set of "clean" CWE IDs (000, 999, 998, 997, 996) as known negatives. Any findings against these are false positives.
- **D15**: Checks that findings include actionable remediation text (at least 20 characters).

## Scoring Metrics

Each level reports three metrics:

- **F1**: Harmonic mean of precision and recall for CWE classification
- **Phase**: Percentage of correct killchain phase assignments
- **Conn**: Percentage of step connections correctly identified

The primary threshold for each level uses one of these metrics (or a derived metric like FP rate). The other metrics are reported for diagnostic purposes.

## History File

Gym results are stored in `.pf-gym-history.json` at the repository root. This file is gitignored and accumulates across runs. It stores:

```json
{
  "runs": [
    {
      "timestamp": "2024-01-15T10:30:00Z",
      "levels": {
        "1": {"passed": true, "f1": 1.0, "phase": 0.0, "conn": 0.0},
        "2": {"passed": true, "f1": 1.0, "phase": 1.0, "conn": 1.0}
      }
    }
  ]
}
```
