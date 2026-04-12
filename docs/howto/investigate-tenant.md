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

## Static Scanner

The investigation system includes a built-in static scanner with 22 rules across 10 CWE types. No LLM access required — all checks are property-based.

### Core Rules (Storage, Key Vault, Logging)

| CWE | What's Checked |
|-----|----------------|
| CWE-532 | Log analytics workspace retention < 90 days |
| CWE-522 | Key Vault soft-delete or purge protection disabled |
| CWE-284 | Storage account public blob access enabled |
| CWE-311 | Storage TLS < 1.2, HTTPS-only not enforced |
| CWE-798 | Hardcoded credentials in resource properties |

### Network Rules

| CWE | What's Checked |
|-----|----------------|
| CWE-284 | NSG inbound allow-all (0.0.0.0/0 or *) on sensitive ports |
| CWE-200 | Static public IP addresses exposed |
| CWE-918 | Missing IP restrictions on web/function apps |

### Identity Rules

| CWE | What's Checked |
|-----|----------------|
| CWE-269 | Over-privileged roles: Owner, Contributor, User Access Administrator at subscription scope |
| CWE-287 | Key Vault not using RBAC authorization model |

### Data Protection Rules

| CWE | What's Checked |
|-----|----------------|
| CWE-311 | SQL Server TLS < 1.2, public network access enabled |
| CWE-311 | Managed disk encryption not enabled |
| CWE-284 | Cosmos DB public network access enabled |

### Compute Rules

| CWE | What's Checked |
|-----|----------------|
| CWE-200 | App Service HTTPS-only not enforced, client certificates not required |
| CWE-284 | App Service public network access enabled |
| CWE-284 | AKS RBAC not enabled, network policy not configured |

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
