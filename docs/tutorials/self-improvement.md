# Self-Improvement with the Gym

This tutorial walks you through Powderfinger's self-improvement loop — how agents automatically climb the detection gym by analyzing failures and proposing prompt improvements.

## How the Gym Works

The detection gym (pf-gym) evaluates agent quality across 15 progressive difficulty levels:

| Level Range | Focus | What's Tested |
|-------------|-------|---------------|
| D1–D5 | Offline detection | CWE classification, resource localization, phase assignment, connection recall |
| D6–D7 | Reference scenarios | Nationfirst and Ridgeline killchain coverage |
| D8 | False positives | ≤5% FP rate on hardened negatives |
| D9–D10 | Cross-evaluation | Severity accuracy, multi-pipeline coverage |
| D11–D12 | Regression tracking | No regression between runs, consistency over 5+ runs |
| D13–D15 | Investigation quality | Finding coverage ≥60%, FP rate ≤10%, remediation quality ≥80% |

## Step 1: Run the Baseline

```bash
powderfinger gym all --max 15
```

Note which levels pass and fail. A typical first run might pass D1–D10 but fail D11–D12 (need history).

## Step 2: Build History

D11 and D12 require historical runs to evaluate regression and stability:

```bash
# Run the gym 5 times to build history
for i in $(seq 1 5); do
  powderfinger gym all --max 10
done

# Now D11 and D12 should pass
powderfinger gym level 11
powderfinger gym level 12
```

## Step 3: Start the Improvement Loop

The climber analyzes gym failures, generates prompt improvement proposals, and re-evaluates:

```bash
# Run a single improvement cycle
powderfinger improve run --target 15

# Or continuously climb until a target level
powderfinger improve climb --target 15

# Check climb history
powderfinger improve history
```

Each cycle:

1. Runs the full gym (D1–D15)
2. Identifies the lowest failing level
3. Analyzes why specific test cases failed
4. Proposes changes to agent prompts
5. Applies proposals and re-evaluates

## Step 4: Monitor with OTEL

Track improvement cycles with OpenTelemetry:

```bash
# Start the OTEL dashboard
powderfinger dashboard up

# Run gym with tracing
powderfinger --otel-endpoint http://localhost:4317 gym all --max 15

# View traces at http://localhost:16686 (Jaeger UI)
```

## Understanding Gym Scores

Each level reports three metrics:

- **F1**: CWE classification F1 score
- **Phase**: Kill-chain phase assignment accuracy
- **Conn**: Step connection recall

```
║ D 1 ✓ F1=100% Phase=0% Conn=0%  ≥90% CWE classification accuracy
```

A `✓` means the level's primary threshold was met. The F1/Phase/Conn scores show detail.

## Deeper dive

- [All Features End-to-End](all-features-end-to-end.md) — every CLI command in one tutorial
- [Walkthrough](walkthrough.md) — narrative demo for screen-recording
- [Attack Paths & Choke Points](attack-paths-choke-points.md) — choke-point analysis deep-dive
- [Runtime Threats](runtime-threats.md) — Activity-Log + Sign-in-Log threat hunting
- [Getting Started](getting-started.md) — quick-start guide

## Next Steps

- [Set up OTEL observability](../howto/setup-otel.md) for detailed tracing
- [Understand the gym levels](../concepts/gym-levels.md) in depth
- [Investigate tenants](../howto/investigate-tenant.md) to test D13–D15
