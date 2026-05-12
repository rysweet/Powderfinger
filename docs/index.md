# Powderfinger

> Deploy vulnerable infrastructure to test your defenses. Then investigate real tenants to find the same weaknesses.

[![CI](https://github.com/rysweet/Powderfinger/actions/workflows/ci.yml/badge.svg)](https://github.com/rysweet/Powderfinger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/rysweet/Powderfinger/blob/main/LICENSE)

[**View on GitHub**](https://github.com/rysweet/Powderfinger){ .md-button .md-button--primary }

## What is Powderfinger?

Powderfinger is a multiagent Rust system with **five complementary modes**:

### 🔴 Weakness Deployment — "Make it vulnerable"

Given a CWE, OWASP category, or plain-English attack description, generate and deploy intentionally vulnerable Azure infrastructure to test your security stack.

### 🔵 Weakness Investigation — "Find what's already wrong"

Given an Azure tenant, run 29 agents and a 230+ CWE static scanner to discover cloud weaknesses, map attack paths, identify choke points, compute risk scores, and generate remediation plans.

### 🟡 Runtime Detection — "Catch it while it happens"

Given an Azure subscription, pull Activity Logs and Entra ID Sign-in Logs via Azure Monitor REST API and run 22 detection rules to find active threats: impossible travel, credential stuffing, RBAC escalation, Key Vault enumeration, storage exfiltration, and more.

### 🟠 Continuous Validation — "Watch it over time"

Schedule-driven re-investigation of a tenant on a fixed interval. Each run is snapshotted and diffed against the previous to produce a delta report (new findings, resolved findings, regressions). See [`powderfinger watch`](reference/cli.md#watch) and the [Continuous Validation](howto/continuous-validation.md) how-to.

### 🟢 Shift-Left — "Catch it before it ships"

The same scanner runs at PR time against `terraform plan` JSON (`scan-plan`) and at deploy time as a webhook that publishes findings to Microsoft Defender for Cloud (`serve`).

All five modes share a single CWE knowledge graph with 959 entries (full MITRE Research Concepts).

## Quick Start: 🔴 Deploy a Weakness

```bash
# Build
cargo build

# Generate Terraform for a single weakness
powderfinger generate CWE-79

# Use natural language
powderfinger scenario "SQL injection to privilege escalation" -a generate -o ./deploy

# Deploy a full killchain
powderfinger pipeline nationfirst --output-dir ./deploy
```

## Quick Start: 🔵 Investigate a Tenant

```bash
# Run a pipeline investigation
powderfinger investigate run <tenant-id> --pattern pipeline

# Fast parallel scan with all agents
powderfinger investigate run <tenant-id> --pattern swarm -o ./results

# Gate on agent success rate (CI use)
powderfinger investigate run <tenant-id> --require-agentic 80

# Generate an interactive HTML dashboard from SARIF findings
powderfinger investigate run <tenant-id> --format sarif -O findings.sarif
powderfinger report dashboard findings.sarif -o report.html --open

# Visualize attack paths and identify choke points
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot | dot -Tpng -o graph.png

# Score investigation quality
powderfinger gym level 13    # Did we find the weaknesses?
```

## Quick Start: 🟡 Continuous Validation

```bash
# Watch a tenant every 30 minutes, diff findings between runs
powderfinger watch <tenant-id> --interval 1800

# Single validation run (CI-friendly)
powderfinger watch <tenant-id> --once --pattern swarm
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

**New here?** Start with [Getting Started](tutorials/getting-started.md), then take the
[All Features End-to-End tour](tutorials/all-features-end-to-end.md) for a runnable demo of every major capability.

## Architecture at a Glance

```mermaid
graph LR
    subgraph RED["🔴 Weakness Deployment"]
        CWE[CWE / OWASP / Description] --> Plan[Terrain Planner]
        Plan --> TF[Terraform Generator]
        TF --> Deploy[Azure Deployer]
        Deploy --> Validate[Exploit Validator]
    end

    subgraph BLUE["🔵 Weakness Investigation"]
        Tenant[Azure Tenant] --> Scanner[Static Scanner]
        Tenant --> Agents[Investigation Agents]
        Scanner --> Merge[Finding Merger]
        Agents --> Merge
        Merge --> Remediate[Remediation Planner]
    end

    subgraph YELLOW["🟡 Runtime Detection"]
        Logs[Activity Logs + Sign-in Logs] --> Engine[Detection Engine]
        Engine --> Findings[Findings with Severity]
    end

    subgraph WATCH["🟠 Continuous Validation"]
        Schedule[Scheduler] --> Investigate[Investigation Run]
        Investigate --> Snap[Snapshot Store]
        Snap --> Diff[Delta Report]
    end

    subgraph GYM["⚖️ Detection Gym"]
        D1["D1-D12: Deployment Quality"]
        D13["D13-D15: Investigation Quality"]
        Improve[Self-Improvement Loop]
    end

    Validate --> D1
    Merge --> D13
    Investigate -->|reuses| Scanner
    Improve -->|better prompts| Agents
```

## Project Stats

- **17 Rust crates** in the workspace
- **910+ tests**, 0 failures
- **15/15 gym levels** passing (D1–D15)
- **29 agent definitions** (17 deployment + 12 investigation)
- **13 recipe workflows**
- **959 CWEs** in the knowledge graph (full MITRE Research Concepts)
- **223 CWEs** with terrain deployment rules
- **80 CWEs** with static scanner detection rules (14 resource domains)
- **100% OWASP Top 10:2025** coverage
- **OWASP Benchmark v1.2** integration (2,740 test cases)

## Installation

Three supported install methods. Each produces a `powderfinger` binary on your
`$PATH`. Terraform and Azure CLI are runtime dependencies for deploy /
investigate; the container image bundles them.

### 1. `cargo install` (from source)

Requires a stable Rust toolchain (`rustup`).

```bash
# From the repo
cargo install --path crates/pf-cli --locked

# Or directly from git (main branch)
cargo install --locked --git https://github.com/rysweet/Powderfinger powderfinger

powderfinger --version
```

You will still need `terraform` and `az` on `$PATH` for deploy / investigate
commands.

### 2. Docker (GHCR)

The release workflow publishes images to GitHub Container Registry on every
`v*.*.*` tag. The image is based on `debian:bookworm-slim` and bundles
`powderfinger`, `terraform`, and `azure-cli`.

```bash
docker pull ghcr.io/rysweet/powderfinger:latest

# Run against your local Azure credentials
docker run --rm -it \
    -v "$HOME/.azure:/home/pf/.azure" \
    -v "$PWD:/work" -w /work \
    ghcr.io/rysweet/powderfinger:latest analyze CWE-532
```

## License

Powderfinger is released under the [MIT License](https://github.com/rysweet/Powderfinger/blob/main/LICENSE).
