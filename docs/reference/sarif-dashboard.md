# SARIF Dashboard Reference

The SARIF dashboard is a self-contained HTML page generated from a SARIF 2.1.0 findings file. It provides an interactive view of investigation results without requiring any external dependencies or servers.

## Generation

```bash
powderfinger report dashboard findings.sarif -o dashboard.html --open
```

See [CLI Reference — report dashboard](cli.md#report-dashboard) for full options.

## Dashboard Components

### Severity Summary Cards

Four cards at the top show counts for each SARIF level:

| Card | SARIF Level | Meaning |
|------|-------------|---------|
| Error | `error` | Critical/High severity findings |
| Warning | `warning` | Medium severity findings |
| Note | `note` | Low/Informational findings |
| Total | — | Sum of all findings |

### Severity Distribution Chart

A doughnut chart (Chart.js) showing the proportion of findings by severity. Hover for exact counts and percentages.

### Findings Table

A filterable, sortable table with columns:

| Column | Description |
|--------|-------------|
| Rule ID | CWE identifier (e.g., `CWE-522`) |
| Level | SARIF severity level |
| Message | Finding description |
| Location | Azure resource ID or file path |
| ATT&CK | MITRE ATT&CK technique ID (when enriched) |

Click column headers to sort. Use the search box to filter by any column value.

### Resource Heatmap

A bar chart showing finding counts grouped by Azure resource type (e.g., `Microsoft.Storage/storageAccounts`, `Microsoft.KeyVault/vaults`). Highlights which resource types have the most exposure.

## SARIF Input Requirements

The dashboard expects a SARIF 2.1.0 JSON file with:

- At least one `run` with `results`
- Each result should have a `ruleId`, `level`, `message`, and at least one `location`
- MITRE ATT&CK enrichment (added automatically by `investigate run`) appears in `result.properties.mitre_attack`

## Workflow

```bash
# 1. Run investigation with SARIF output
powderfinger investigate run <TENANT_ID> --format sarif -O findings.sarif

# 2. Generate dashboard
powderfinger report dashboard findings.sarif -o dashboard.html --open

# 3. Optionally generate compliance report too
powderfinger report compliance findings.sarif -o compliance.html --open
```

## Embedding in CI

Generate the dashboard in CI and publish as a build artifact:

```yaml
- name: Generate SARIF Dashboard
  run: |
    powderfinger investigate run $TENANT_ID --format sarif -O findings.sarif --demo
    powderfinger report dashboard findings.sarif -o dashboard.html

- uses: actions/upload-artifact@v4
  with:
    name: sarif-dashboard
    path: dashboard.html
```

## See Also

- [CLI Reference — report dashboard](cli.md#report-dashboard) for command options
- [How-To: Investigate a Tenant](../howto/investigate-tenant.md) for generating SARIF input
- [Concept: Risk Scoring](../concepts/risk-scoring.md) for the risk score shown in the dashboard
- [How-To: Compliance Reporting](../howto/compliance-reporting.md) for the compliance companion report
