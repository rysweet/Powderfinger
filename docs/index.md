# Powderfinger

> Dynamic generation of killchain resources from descriptions of weaknesses — integrated with MITRE, OWASP, and Azure

## What is Powderfinger?

Powderfinger is a multiagent Rust system that takes descriptions of security weaknesses (CWEs), OWASP categories, or narrative attack scenarios and:

1. **Analyzes** the weakness via a CWE knowledge graph (959 CWEs — full MITRE Research Concepts, ATT&CK technique mapping, 100% OWASP Top 10:2025)
2. **Plans** the Azure infrastructure "terrain" needed to replicate the weakness (223 CWEs with terrain rules)
3. **Generates** Terraform templates to provision intentionally vulnerable resources
4. **Composes** individual weakness templates into multi-step killchains
5. **Deploys** composed killchains to Azure with exploit probes and validation
6. **Evaluates** detection quality via the pf-gym D1–D15 progressive harness
7. **Investigates** existing Azure tenants for cloud weaknesses using 29 agents, 80-CWE static scanner, and 7 multiagent workflow patterns
8. **Improves** agent prompts via self-improvement loop with failure analysis

## Quick Start

```bash
# Build
cargo build

# Generate Terraform for a single CWE
powderfinger generate CWE-79

# Generate a full killchain pipeline
powderfinger pipeline nationfirst --output-dir ./deploy

# Run the detection gym
powderfinger gym all --max 15

# Natural language scenario
powderfinger scenario "SQL injection to privilege escalation" -a generate -o ./deploy

# Investigate an Azure tenant
powderfinger investigate run <tenant-id> --pattern pipeline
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
graph TD
    subgraph Input
        CWE[CWE IDs] --> SC[Scenario Resolver]
        OWASP[OWASP Categories] --> SC
        NL[Narrative Description] --> SC
    end

    subgraph Pipeline
        SC --> KG[CWE Knowledge Graph]
        KG --> TP[Terrain Planner]
        TP --> TF[Terraform Generator]
        TF --> CC[Killchain Composer]
        CC --> AD[Azure Deployer]
        AD --> VP[Exploit Validator]
    end

    subgraph Evaluation
        VP --> GYM[Detection Gym D1-D15]
        GYM --> IMP[Self-Improvement Loop]
        IMP -->|prompt proposals| KG
    end

    subgraph Investigation
        INV[Azure Tenant] --> SCAN[Static Scanner]
        INV --> AGENTS[Investigation Agents]
        SCAN --> EVAL[Gym Evaluation]
        AGENTS --> EVAL
        EVAL --> GYM
    end
```

## Project Stats

- **16 Rust crates** in the workspace
- **910+ tests**, 0 failures
- **15/15 gym levels** passing (D1–D15)
- **29 agent definitions** (17 core + 12 investigation)
- **13 recipe workflows**
- **959 CWEs** in the knowledge graph (full MITRE Research Concepts)
- **223 CWEs** with terrain deployment rules
- **80 CWEs** with static scanner detection rules (14 resource domains)
- **100% OWASP Top 10:2025** coverage
- **OWASP Benchmark v1.2** integration (2,740 test cases)
