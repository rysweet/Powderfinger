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

Investigation produces two files in the output directory:

- `investigation-report.json` — Structured JSON with all findings
- `findings-summary.md` — Human-readable markdown summary

Each finding includes:

- CWE ID and severity (Critical/High/Medium/Low)
- Affected Azure resource ID and type
- Evidence description
- Remediation recommendation

## Static Scanner

The investigation system includes a built-in static scanner that checks for 9 common CWE patterns without requiring LLM access:

| CWE | What's Checked |
|-----|----------------|
| CWE-532 | Log analytics workspace retention < 90 days |
| CWE-522 | Key Vault soft-delete or purge protection disabled |
| CWE-284 | Storage account public blob access enabled |
| CWE-311 | Storage account infrastructure encryption disabled |
| CWE-269 | Subscription-level Owner/Contributor role assignments |
| CWE-200 | App Service HTTPS-only not enforced |
| CWE-918 | Function apps with no IP restrictions |
| CWE-798 | Hardcoded credentials in resource properties |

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
