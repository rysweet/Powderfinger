# How to Investigate an Azure Tenant

Use Powderfinger's multiagent investigation system to scan an Azure tenant for cloud weaknesses.

## Prerequisites

- Azure CLI authenticated: `az login`
- Active subscription with Reader access (minimum)

## Basic Investigation

```bash
powderfinger investigate run <tenant-id> --pattern pipeline
```

This runs the default pipeline pattern: scan → extract → correlate → paths → remediate.

## Choose a Pattern

Seven multiagent workflow patterns are available:

```bash
# List all patterns
powderfinger investigate patterns
```

| Pattern | Description | Best For |
|---------|-------------|----------|
| `pipeline` | Sequential: scan → extract → correlate → paths → remediate | General-purpose scans |
| `debate` | Adversarial: exploit-analyst vs defense-analyst + verdict | Contested findings |
| `swarm` | Parallel: all specialists run simultaneously, merge findings | Speed |
| `hierarchical` | Lead agent delegates to specialists, synthesizes results | Complex tenants |
| `mapreduce` | Per-resource-group parallel analysis, cross-RG merge | Large tenants |
| `consensus` | Vote-based: multiple agents validate each finding | High-confidence results |
| `iterative` | Repeated passes until convergence | Deep analysis |

## Filter by Subscription

```bash
powderfinger investigate run <tenant-id> \
  --pattern swarm \
  --subscription <subscription-id>
```

## Multi-Tenant Support

Use `--azure-config-dir` for multi-tenant scenarios:

```bash
powderfinger investigate run <tenant-id> \
  --pattern pipeline \
  --azure-config-dir ~/.azure-cybergym11
```

## Output

Investigation produces three files in the output directory:

- `investigation-report.json` — Structured JSON with all findings, severity breakdowns, CWE groups, and resource group summaries
- `findings-summary.md` — Human-readable markdown with CWE summary table and resource group hotspot analysis
- `findings.sarif` — SARIF 2.1.0 output for integration with security dashboards (GitHub Advanced Security, Azure DevOps, etc.)

Each finding includes:

- CWE ID and severity (Critical/High/Medium/Low)
- Affected Azure resource ID and type
- Evidence description
- Remediation recommendation

## Generate a Visual Dashboard

After producing SARIF output, generate an interactive HTML dashboard for sharing with stakeholders:

```bash
powderfinger investigate run <tenant-id> --format sarif -O findings.sarif
powderfinger report dashboard findings.sarif -o report.html --open
```

The dashboard includes severity cards, a doughnut chart, a filterable findings table with CWE drill-down, and a resource-type heatmap. See the [CLI reference](../reference/cli.md#report-dashboard) for all options.

## Generate a Compliance Report

After producing SARIF output, generate a compliance-mapped report for auditors and GRC teams:

```bash
powderfinger report compliance findings.sarif -o compliance.html --open
```

The compliance report maps each finding's CWE to controls in CIS Azure Benchmark, NIST 800-53, and SOC 2. See the [Compliance Reporting how-to](compliance-reporting.md) for details.

## Static Scanner

The investigation system includes a built-in static scanner with **80 CWE-specific rules** across **14 resource domains**. No LLM access required — all checks are property-based.

### Resource Domain Coverage

| Domain | CWEs | What's Checked |
|--------|------|----------------|
| Storage | CWE-284, CWE-311, CWE-319 | Public blob access, TLS < 1.2, HTTPS-only, network rules |
| Key Vault | CWE-522, CWE-320 | Soft-delete, purge protection, RBAC authorization |
| SQL | CWE-89, CWE-311, CWE-312 | Public access, TLS, auditing, transparent data encryption |
| Network | CWE-284, CWE-200, CWE-918 | NSG allow-all rules, public IPs, missing IP restrictions |
| Identity | CWE-269, CWE-287, CWE-250 | Over-privileged roles, RBAC gaps, excessive permissions |
| Crypto | CWE-327, CWE-328, CWE-330 | Weak algorithms, insufficient key sizes, weak hashing |
| Containers | CWE-250, CWE-284 | Privileged containers, missing network policies, RBAC |
| API Management | CWE-284, CWE-319 | Missing auth, HTTP backends, subscription key requirements |
| Messaging | CWE-311, CWE-284 | Unencrypted transport, public access, missing auth |
| Monitoring | CWE-532, CWE-778 | Log retention, diagnostic settings, missing alerts |
| Cosmos DB | CWE-284, CWE-311 | Public access, network restrictions |
| Web Apps | CWE-200, CWE-284, CWE-319 | HTTPS-only, client certs, managed identity |
| Caching | CWE-311, CWE-319 | Non-TLS connections, minimum TLS version |
| IAM | CWE-269, CWE-732 | Subscription-level Owner/Contributor, custom role gaps |

## Cross-Run Memory

Investigations automatically persist findings to a local SQLite database. On subsequent runs against the same tenant, prior findings are loaded and provided to agents as reference context. See [How to Use Cross-Run Memory](cross-run-memory.md) for details.

## Evaluate Investigation Quality

Feed investigation results into the gym for D13–D15 evaluation:

```bash
# D13: Finding coverage ≥60% of deployed CWEs
powderfinger gym level 13

# D14: False positive rate ≤10%
powderfinger gym level 14

# D15: Remediation quality ≥80%
powderfinger gym level 15
```
