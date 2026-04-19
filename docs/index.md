# Powderfinger

> Deploy vulnerable infrastructure to test your defenses. Then investigate real tenants to find the same weaknesses.

## What is Powderfinger?

Powderfinger is a multiagent Rust system with **three complementary halves**:

### 🔴 Weakness Deployment — "Make it vulnerable"

Given a CWE, OWASP category, or plain-English attack description, generate and deploy intentionally vulnerable infrastructure on **Azure**, **AWS**, or **GCP** to test your security stack.

### 🔵 Weakness Investigation — "Find what's already wrong"

Given a cloud account (Azure tenant, AWS account, or GCP project), run 29 agents and an 80-CWE static scanner to discover cloud weaknesses, map attack paths, and generate remediation plans. Findings are enriched with MITRE ATT&CK techniques and compliance framework controls (NIST 800-53, CIS, PCI DSS, SOC 2).

### 🟢 Shift-Left — "Catch it before it ships"

The same scanner runs at PR time against `terraform plan` JSON (`scan-plan`) and at deploy time as a webhook that publishes findings to Microsoft Defender for Cloud (`serve`).

All three halves share a single CWE knowledge graph with 959 entries (full MITRE Research Concepts).

## Quick Start: 🔴 Deploy a Weakness

```bash
# Build
cargo build

# Generate Terraform for a single weakness (Azure default)
powderfinger generate CWE-79

# Target AWS or GCP
powderfinger generate CWE-79 --provider aws
powderfinger generate CWE-79 --provider gcp

# Use natural language
powderfinger scenario "SQL injection to privilege escalation" -a generate -o ./deploy

# Deploy a full killchain
powderfinger pipeline nationfirst --output-dir ./deploy
```

## Quick Start: 🔵 Investigate a Tenant

```bash
# Run a pipeline investigation (Azure)
powderfinger investigate run <tenant-id> --pattern pipeline

# Investigate AWS or GCP
powderfinger investigate run <account-id> --provider aws --pattern swarm
powderfinger investigate run <project-id> --provider gcp --pattern swarm

# Generate SARIF with compliance annotations
powderfinger investigate run <tenant-id> \
    --format sarif --compliance nist-800-53 -O findings.sarif

# Visualize attack paths
powderfinger graph render --from-findings ./investigate --format mermaid

# Import into the findings dashboard
powderfinger findings import findings.sarif
powderfinger findings serve   # opens http://127.0.0.1:8480

# Score investigation quality
powderfinger gym level 13    # Did we find the weaknesses?
```

## Quick Start: 🟢 Shift-Left

```bash
# PR time: gate a Terraform plan in CI (exits 2 on High+ findings)
terraform show -json tfplan.binary > plan.json
powderfinger scan-plan plan.json --format sarif --output results.sarif

# Deploy time: run as a webhook that posts findings to Defender for Cloud
powderfinger serve --bind 0.0.0.0:8080 --subscription <SUBSCRIPTION_ID>
```

See [Shift-Left at PR Time](howto/shift-left-pr-time.md) and
[Deploy-Time Shift-Left](howto/shift-left-deploy-time.md) for the full guides.

## Documentation

| Section | Description |
|---------|-------------|
| [Tutorials](tutorials/getting-started.md) | Learn Powderfinger step by step |
| [How-To Guides](howto/generate-killchain.md) | Task-oriented guides for specific goals |
| [Reference](reference/cli.md) | Complete CLI and API reference |
| [Concepts](concepts/architecture.md) | Understanding the system design |

## Architecture at a Glance

```mermaid
graph LR
    subgraph RED["🔴 Weakness Deployment"]
        CWE[CWE / OWASP / Description] --> Plan[Terrain Planner]
        Plan --> TF[Terraform Generator]
        TF --> Deploy[Cloud Deployer<br/>Azure · AWS · GCP]
        Deploy --> Validate[Exploit Validator]
    end

    subgraph BLUE["🔵 Weakness Investigation"]
        Tenant[Cloud Account] --> Scanner[Static Scanner]
        Tenant --> Agents[Investigation Agents]
        Scanner --> Enrich[Enrichment Pipeline<br/>ATT&CK · Compliance]
        Agents --> Enrich
        Enrich --> Merge[Finding Merger]
        Merge --> Remediate[Remediation Planner]
        Merge --> Dash[Findings Dashboard]
    end

    subgraph GYM["⚖️ Detection Gym"]
        D1["D1-D12: Deployment Quality"]
        D13["D13-D15: Investigation Quality"]
        Improve[Self-Improvement Loop]
    end

    Validate --> D1
    Merge --> D13
    Improve -->|better prompts| Agents
```

## Project Stats

- **20 Rust crates** in the workspace
- **1,200+ tests**, 0 failures
- **15/15 gym levels** passing (D1–D15)
- **29 agent definitions** (17 deployment + 12 investigation)
- **13 recipe workflows**
- **959 CWEs** in the knowledge graph (full MITRE Research Concepts)
- **223 CWEs** with terrain deployment rules (Azure: 223, AWS: 50, GCP: 35)
- **80 CWEs** with static scanner detection rules (14 resource domains)
- **100% OWASP Top 10:2025** coverage
- **OWASP Benchmark v1.2** integration (2,740 test cases)
- **4 compliance frameworks** mapped (NIST 800-53, CIS Azure, PCI DSS, SOC 2)
- **3 cloud providers** supported (Azure, AWS, GCP)
