# How to Investigate a Cloud Account

Use Powderfinger's multiagent investigation system to scan a cloud account for weaknesses. Supports **Azure** (default), **AWS**, and **GCP**.

## Prerequisites

**Azure** (default):

- Azure CLI authenticated: `az login`
- Active subscription with Reader access (minimum)

**AWS:**

- AWS credentials configured: `aws configure` or `AWS_PROFILE` set
- IAM policy with `SecurityAudit` managed policy (minimum)

**GCP:**

- Google Cloud authenticated: `gcloud auth login`
- Viewer role on target project (minimum)

## Basic Investigation

```bash
# Azure tenant (default provider)
powderfinger investigate run <tenant-id> --pattern pipeline

# AWS account
powderfinger investigate run <account-id> --provider aws --pattern pipeline

# GCP project
powderfinger investigate run <project-id> --provider gcp --pattern pipeline
```

This runs the default pipeline pattern: scan → extract → correlate → paths → remediate.

Powderfinger validates credentials before starting the scan. If authentication
fails, the command exits immediately with an actionable error message.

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

## Filter by Subscription or Account

```bash
# Azure: filter to a specific subscription
powderfinger investigate run <tenant-id> \
  --pattern swarm \
  --subscription <subscription-id>

# AWS: filter to a specific account
powderfinger investigate run <account-id> \
  --provider aws --pattern swarm \
  --subscription <account-id>
```

## Multi-Tenant / Multi-Account Support

Use `--azure-config-dir` for Azure multi-tenant scenarios:

```bash
powderfinger investigate run <tenant-id> \
  --pattern pipeline \
  --azure-config-dir ~/.azure-cybergym11
```

For AWS, set `AWS_PROFILE` per-account:

```bash
AWS_PROFILE=prod powderfinger investigate run <account-id> --provider aws
```

## Output

Investigation produces three files in the output directory:

- `investigation-report.json` — Structured JSON with all findings, severity breakdowns, CWE groups, and resource group summaries
- `findings-summary.md` — Human-readable markdown with CWE summary table and resource group hotspot analysis
- `findings.sarif` — SARIF 2.1.0 output for integration with security dashboards (GitHub Advanced Security, Azure DevOps, etc.)

Each finding includes:

- CWE ID and severity (Critical/High/Medium/Low)
- Affected resource ID and type (Azure, AWS, or GCP)
- MITRE ATT&CK technique mappings (when enrichment is enabled)
- Compliance framework controls (with `--compliance`)
- Evidence description
- Remediation recommendation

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

## Enrich with ATT&CK and Compliance

Add MITRE ATT&CK techniques and compliance controls to findings:

```bash
powderfinger investigate run <tenant-id> \
  --format sarif \
  --compliance nist-800-53 \
  -O findings-with-compliance.sarif
```

See [Enrichment Pipeline](../concepts/enrichment-pipeline.md) for how enrichment works and [Compliance Reports](compliance-reports.md) for generating full compliance reports.

## Visualize Attack Paths

Build an attack graph from investigation findings:

```bash
powderfinger graph render --from-findings ./investigate --format mermaid -o attack.md
powderfinger graph paths --from-findings ./investigate --max-paths 5
```

See [Attack Graphs](attack-graphs.md) for the full workflow.

## Import into Findings Dashboard

Track investigation results over time:

```bash
powderfinger findings import findings.sarif --label "prod-scan-2026-04"
powderfinger findings serve
```

See [Findings Dashboard](sarif-dashboard.md) for the full dashboard guide.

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

## See Also

- [Multi-Cloud Workflows](multi-cloud.md) — AWS and GCP investigation details
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How findings are enriched
- [CLI Reference](../reference/cli.md) — Full `investigate` command options
