# How to Use the Findings Dashboard

View, compare, and trend investigation results in a local web dashboard.

## Prerequisites

- A completed investigation run with `--format sarif` output
- No external dependencies — the dashboard is fully embedded in the `powderfinger` binary

## Quick Start

```bash
# Import a SARIF file
powderfinger findings import findings.sarif

# Start the dashboard
powderfinger findings serve
```

Open `http://127.0.0.1:8480` in your browser.

## Import SARIF Files

Import one or more SARIF files into the local findings database:

```bash
# Import a single file
powderfinger findings import findings.sarif

# Import multiple files
powderfinger findings import run1.sarif run2.sarif run3.sarif

# Import with a label for easier identification
powderfinger findings import findings.sarif --label "prod-scan-2026-04"
```

Imports are validated: the file must be valid JSON, conform to SARIF 2.1.0
schema, and be ≤50 MB. Malformed or oversized files are rejected with a clear
error.

## Start the Dashboard

```bash
powderfinger findings serve
```

```
Findings dashboard listening on http://127.0.0.1:8480
Database: ~/.powderfinger/findings.db (3 scans, 142 findings)
Press Ctrl+C to stop.
```

The dashboard binds to `127.0.0.1` only — it is not accessible from other
machines on the network. This is a security requirement, not a bug.

### Custom Port

```bash
powderfinger findings serve --port 9090
```

### Authentication Token

On shared machines, protect the dashboard with a token:

```bash
powderfinger findings serve --token my-secret-token
```

All API requests must then include `Authorization: Bearer my-secret-token`.
The browser UI prompts for the token on first load.

## Dashboard Views

### Findings Table

The main view shows all imported findings with sortable columns:

| Column | Description |
|--------|-------------|
| CWE | CWE identifier with link to MITRE |
| Severity | Critical / High / Medium / Low |
| Resource | Affected Azure/AWS/GCP resource |
| ATT&CK | Mapped techniques (linked to attack.mitre.org) |
| Compliance | Framework controls (NIST, CIS, PCI, SOC 2) |
| First Seen | Date of first detection |
| Last Seen | Date of most recent detection |
| Status | New / Recurring / Resolved |

### Trend Charts

Track finding counts over time:

- **Severity trend** — stacked area chart of Critical/High/Medium/Low over time
- **CWE frequency** — top 10 most frequently detected CWEs
- **Resolution rate** — percentage of findings resolved between scans

Charts use embedded Chart.js — no external CDN or network requests.

### Scan Comparison

Compare two scans side by side:

```
Scan Comparison: prod-scan-2026-03 → prod-scan-2026-04

  New findings:      +7
  Resolved:          -12
  Unchanged:         128
  Net change:        -5 (improvement)

  New:
    CWE-798  High   rg-prod/kv-secrets-01     Hardcoded credentials
    CWE-311  Medium rg-prod/storage-logs-02   Unencrypted storage
    ...

  Resolved:
    CWE-532  High   rg-prod/app-logging-01    Log info exposure
    ...
```

## Pipeline Integration

Import SARIF from CI for continuous tracking:

```bash
# In your CI pipeline
powderfinger investigate run $TENANT_ID \
    --format sarif -O findings.sarif

# Import to the shared dashboard DB
powderfinger findings import findings.sarif \
    --label "ci-$(date +%Y%m%d)" \
    --db /shared/findings.db
```

### Custom Database Location

By default, the database is `~/.powderfinger/findings.db`. Override with
`--db`:

```bash
powderfinger findings serve --db /path/to/findings.db
powderfinger findings import results.sarif --db /path/to/findings.db
```

The database file is created with `0600` permissions (owner read/write only).

## REST API

The dashboard exposes a JSON API for programmatic access:

```bash
# List all scans
curl http://127.0.0.1:8480/api/scans

# Get findings for a scan
curl http://127.0.0.1:8480/api/scans/1/findings

# Get trend data
curl http://127.0.0.1:8480/api/trends?days=30

# Compare two scans
curl http://127.0.0.1:8480/api/compare?baseline=1&current=2

# Export as HTML report
curl http://127.0.0.1:8480/api/export/html -o report.html
```

See [Dashboard API Reference](../reference/dashboard-api.md) for the full
endpoint specification.

## Security Model

The dashboard enforces several security controls:

- **Localhost only** — binds to `127.0.0.1`, never `0.0.0.0`
- **CSP headers** — `default-src 'self'`; no external resource loads
- **SQL injection protection** — all queries use parameterized statements
- **XSS prevention** — all user-visible text uses `textContent`, not `innerHTML`
- **Input validation** — SARIF imports validated for schema, size (≤50 MB), and JSON validity
- **File permissions** — SQLite database created with `0600` permissions
- **Optional auth** — `--token` flag for shared-machine deployments

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Server stopped cleanly / import succeeded |
| 1 | Invalid SARIF file or schema error |
| 2 | Database error (corrupt or inaccessible) |
| 3 | Port already in use |

## See Also

- [Dashboard API Reference](../reference/dashboard-api.md) — REST endpoints and response schemas
- [Investigate a Tenant](investigate-tenant.md) — Producing SARIF output for import
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How ATT&CK and compliance data enrich findings
