# Getting Started with Powderfinger

This tutorial walks you through Powderfinger's core workflow: from a CWE identifier to a deployed, validated Azure killchain.

## Prerequisites

- Rust toolchain (edition 2024)
- Terraform ≥ 1.12
- Azure CLI (`az`) with an active subscription (for deployment)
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
- Required Azure resource types

## Step 3: Generate Terraform

Generate an intentionally vulnerable Terraform template:

```bash
powderfinger generate CWE-79
```

Output shows the HCL template with:

- Azure resources configured to exhibit the weakness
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

## Step 5: Deploy to Azure

Deploy the composed killchain:

```bash
powderfinger deploy CWE-79 CWE-89 CWE-269 \
  --output-dir ./deploy \
  --apply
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

## Deeper dive

- [All Features End-to-End](all-features-end-to-end.md) — every CLI command in one tutorial
- [Walkthrough](walkthrough.md) — narrative demo for screen-recording
- [Attack Paths & Choke Points](attack-paths-choke-points.md) — choke-point analysis deep-dive
- [Runtime Threats](runtime-threats.md) — Activity-Log + Sign-in-Log threat hunting
- [Self-Improvement](self-improvement.md) — gym climbing in depth

## Next Steps

- [Generate a custom killchain](../howto/generate-killchain.md) for your specific CWEs
- [Investigate an Azure tenant](../howto/investigate-tenant.md) for weaknesses
- [Understand the architecture](../concepts/architecture.md) and crate design
- [Set up OTEL observability](../howto/setup-otel.md) for tracing
