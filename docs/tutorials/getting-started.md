# Getting Started with Powderfinger

This tutorial walks you through Powderfinger's core workflow: from a CWE identifier to a deployed, validated killchain.

## Prerequisites

- Rust toolchain (edition 2024)
- Terraform ≥ 1.12
- Azure CLI (`az`), AWS CLI (`aws`), or GCP CLI (`gcloud`) with active credentials (for deployment/investigation)
- Docker (optional, for OTEL dashboard)

## Step 1: Build the Project

```bash
cargo build
```

This compiles all 16 workspace crates. The main binary is `powderfinger`.

## Step 2: Analyze a CWE

Start by analyzing a single weakness:

```bash
powderfinger analyze CWE-79
```

This queries the CWE knowledge graph (959 CWEs) and returns:

- Weakness description and severity
- MITRE ATT&CK technique mappings
- OWASP category associations
- Required cloud resource types (Azure, AWS, or GCP)

## Step 3: Generate Terraform

Generate an intentionally vulnerable Terraform template:

```bash
# Azure (default)
powderfinger generate CWE-79

# AWS or GCP
powderfinger generate CWE-79 --provider aws
powderfinger generate CWE-79 --provider gcp
```

Output shows the HCL template with:

- Cloud resources configured to exhibit the weakness
- Comments explaining why each misconfiguration matters
- Variables for customization

## Step 4: Compose a Killchain

Combine multiple CWEs into a multi-step killchain:

```bash
powderfinger compose CWE-79 CWE-89 CWE-269
```

The composer:

1. Resolves each CWE's terrain requirements
2. Merges shared resources (e.g., one App Service Plan for multiple web apps)
3. Creates step connections between weaknesses
4. Outputs a unified Terraform template

## Step 5: Deploy to a Cloud Provider

Deploy the composed killchain:

```bash
# Azure (default)
powderfinger deploy CWE-79 CWE-89 CWE-269 \
  --output-dir ./deploy \
  --apply

# AWS
powderfinger deploy CWE-79 CWE-89 CWE-269 \
  --provider aws --output-dir ./deploy --apply
```

Without `--apply`, Powderfinger generates Terraform files and runs `terraform validate`. With `--apply`, it also runs `terraform apply`.

## Step 6: Use a Reference Pipeline

For pre-built killchains, use the pipeline command:

```bash
# List available pipelines
powderfinger pipeline all --output-dir ./deploy

# Generate a specific pipeline
powderfinger pipeline nationfirst --output-dir ./deploy
```

Reference pipelines include:

| Pipeline | Steps | Description |
|----------|-------|-------------|
| nationfirst | 6 | Log exposure → credential theft → privilege escalation |
| ridgeline | 6 | Web app exploitation → lateral movement → data exfiltration |

## Step 7: Run the Detection Gym

Evaluate detection quality across 15 progressive levels:

```bash
powderfinger gym all --max 15
```

Levels D1–D5 test offline detection accuracy. D6–D10 test cross-scenario evaluation. D11–D12 track regression and stability. D13–D15 evaluate investigation quality.

## Step 8: Natural Language Scenarios

Describe an attack in plain English:

```bash
powderfinger scenario "SQL injection to privilege escalation" \
  -a generate \
  -o ./deploy
```

The scenario resolver maps 96 concept keywords to CWE combinations automatically.

## Next Steps

- [Generate a custom killchain](../howto/generate-killchain.md) for your specific CWEs
- [Investigate a cloud account](../howto/investigate-tenant.md) for weaknesses
- [Deploy on AWS or GCP](../howto/multi-cloud.md) for multi-cloud workflows
- [Visualize attack paths](../howto/attack-graphs.md) from findings
- [Understand the architecture](../concepts/architecture.md) and crate design
- [Set up OTEL observability](../howto/setup-otel.md) for tracing
