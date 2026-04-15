# Powderfinger

> Deploy vulnerable infrastructure to test your defenses. Then investigate real tenants to find the same weaknesses.

## What is Powderfinger?

Powderfinger is a multiagent Rust system with **two complementary halves**:

### 🔴 Weakness Deployment — "Make it vulnerable"

Given a CWE, OWASP category, or plain-English attack description, generate and deploy intentionally vulnerable Azure infrastructure to test your security stack.

### 🔵 Weakness Investigation — "Find what's already wrong"

Given an Azure tenant, run 29 agents and an 80-CWE static scanner to discover cloud weaknesses, map attack paths, and generate remediation plans.

Both halves share a single CWE knowledge graph with 959 entries (full MITRE Research Concepts).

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

# Score investigation quality
powderfinger gym level 13    # Did we find the weaknesses?
```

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

- **16 Rust crates** in the workspace
- **910+ tests**, 0 failures
- **15/15 gym levels** passing (D1–D15)
- **29 agent definitions** (17 deployment + 12 investigation)
- **13 recipe workflows**
- **959 CWEs** in the knowledge graph (full MITRE Research Concepts)
- **223 CWEs** with terrain deployment rules
- **80 CWEs** with static scanner detection rules (14 resource domains)
- **100% OWASP Top 10:2025** coverage
- **OWASP Benchmark v1.2** integration (2,740 test cases)
