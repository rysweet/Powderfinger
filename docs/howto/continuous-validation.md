# Continuous Validation

Re-run investigations on a schedule and track how your tenant's security posture changes over time.

## When to use

- **Drift detection** — catch new vulnerabilities introduced between deploys.
- **Remediation verification** — confirm that fixes stick across runs.
- **Regression monitoring** — alert when a previously-resolved finding reappears.
- **CI gating** — run `--once` in a pipeline to fail on new findings.

## Quick start

```bash
# Run every hour (default), snapshots in ./watch-snapshots/
powderfinger watch <TENANT_ID>

# Run once for CI
powderfinger watch <TENANT_ID> --once --pattern swarm
```

## Snapshots

Each run produces a JSON snapshot saved to `--snapshot-dir` (default `./watch-snapshots/`). Snapshots contain:

- Run ID, timestamp, tenant ID
- List of findings (CWE ID, resource ID, severity, title)
- Resources scanned count and duration

Snapshots are pruned automatically when the count exceeds `--max-snapshots` (default 100, oldest first). Set `--max-snapshots 0` to keep all.

## Delta reports

When a previous snapshot exists, the watcher diffs the two runs:

| Category | Meaning |
|----------|---------|
| **New findings** | Present now, absent in baseline |
| **Resolved** | Present in baseline, absent now |
| **Regressions** | New finding whose key appeared in a prior resolved set |
| **Unchanged** | Present in both runs |

A finding is keyed by `cwe_id::resource_id`. Regression tracking is cumulative across the session — if a finding was resolved in run 2 and reappears in run 5, it's flagged as a regression.

## Options reference

| Flag | Default | Description |
|------|---------|-------------|
| `-p, --pattern` | `pipeline` | Investigation pattern |
| `-s, --subscription` | (all) | Filter to one subscription |
| `-i, --interval` | `3600` | Seconds between runs |
| `--snapshot-dir` | `./watch-snapshots` | Snapshot storage path |
| `--max-snapshots` | `100` | Retention limit (0 = unlimited) |
| `--once` | off | Single run, then exit |
| `--demo` | off | Fabricated sample data |

## CI integration

Use `--once` in CI to gate on delta:

```bash
powderfinger watch $TENANT_ID --once --pattern pipeline
# Exit code 0 = success (even if findings exist)
# Pipe to jq or parse the delta output for policy decisions
```

## Relationship to event-driven investigation

`powderfinger watch` is **schedule-driven** — it runs at fixed intervals regardless of activity. For **event-driven** investigation triggered by Azure Activity Log changes, see [Event-Driven Investigation](event-driven-investigation.md). Both use the same underlying investigation engine and can run side by side.
