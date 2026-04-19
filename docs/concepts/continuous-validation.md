# Continuous Validation

Continuous validation re-runs investigations on a schedule, snapshots each result, and diffs consecutive runs to produce a delta report — surfacing new findings, resolved findings, and regressions automatically.

## How It Works

```mermaid
graph LR
    Sched[Scheduler] --> Run[Investigation Run]
    Run --> Snap[Snapshot Store]
    Snap --> Diff[Delta Engine]
    Diff --> Report[Delta Report]
    Report --> New[New Findings]
    Report --> Resolved[Resolved Findings]
    Report --> Regression[Regressions]
```

1. **Run** — Executes `powderfinger investigate run` with the configured pattern
2. **Snapshot** — Saves the result as a JSON snapshot in the snapshot directory
3. **Diff** — Compares with the previous snapshot to identify changes
4. **Report** — Produces a delta report with four categories:
   - **New findings** — present in current run but not the baseline
   - **Resolved findings** — present in baseline but not the current run
   - **Regressions** — findings that were previously resolved but reappeared
   - **Unchanged** — count of findings present in both runs
5. **Prune** — Removes old snapshots beyond the retention limit
6. **Sleep** — Waits for the configured interval and repeats (unless `--once`)

## CLI

```bash
# Run continuously every 30 minutes
powderfinger watch <TENANT_ID> --interval 1800

# Single run for CI gating
powderfinger watch <TENANT_ID> --once --pattern swarm

# Demo mode (no Azure credentials needed)
powderfinger watch demo-tenant --demo --once
```

See [CLI Reference — watch](../reference/cli.md#watch) for full options.

## CI Integration

Use `--once` in CI pipelines to get a single validation run that produces a delta report and exits:

```yaml
- name: Continuous Validation
  run: powderfinger watch $TENANT_ID --once --pattern pipeline
```

The command exits 0 on success and non-zero if the investigation itself fails.

## Snapshot Storage

Snapshots are stored as JSON files in the snapshot directory (default: `./watch-snapshots`). Each snapshot includes:

- Investigation findings
- Risk score
- Timestamp
- Pattern used

## Relationship to Other Features

- [Runtime Threat Detection](runtime-threat-detection.md) — runtime findings are included in each validation run
- [Risk Scoring](risk-scoring.md) — trend tracking builds on successive validation snapshots
- [How-To: Continuous Validation](../howto/continuous-validation.md) — step-by-step setup
- [CLI Reference — watch](../reference/cli.md#watch) for command options
