# Powderfinger

> Dynamic generation of killchain resources from descriptions of weaknesses — integrated with MITRE, OWASP, and Azure

[![CI](https://github.com/cloud-ecosystem-security/Powderfinger/actions/workflows/ci.yml/badge.svg)](https://github.com/cloud-ecosystem-security/Powderfinger/actions/workflows/ci.yml) [![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://cloud-ecosystem-security.github.io/Powderfinger/)

## Overview

Powderfinger is a multiagent Rust system that takes descriptions of security weaknesses (CWEs), OWASP categories, or narrative attack scenarios and:

1. **Analyzes** the weakness via a CWE knowledge graph (959 CWEs — full MITRE Research Concepts, ATT&CK technique mapping, 100% OWASP Top 10:2025)
2. **Plans** the Azure infrastructure "terrain" needed to replicate the weakness (223 CWEs with terrain rules)
3. **Generates** Terraform templates to provision intentionally vulnerable resources
4. **Composes** individual weakness templates into multi-step killchains
5. **Deploys** composed killchains to Azure with exploit probes and validation
6. **Evaluates** detection quality via the pf-gym D1-D15 progressive harness
7. **Investigates** existing Azure tenants for cloud weaknesses using 29 agents, 80-CWE static scanner, and 7 multiagent workflow patterns
8. **Remediates** with Terraform fix templates and az CLI commands, validated end-to-end
9. **Improves** agent prompts via self-improvement loop with failure analysis
10. **Benchmarks** against OWASP Benchmark v1.2 (2,740 test cases across 11 CWE categories)
11. **Orchestrates** via YAML recipe workflows (amplihack-recipe-runner pattern)

## Architecture

```mermaid
graph TD
    subgraph Input["Input Layer"]
        I1["CWE IDs"] --> SC
        I2["OWASP Categories"] --> SC
        I3["Narrative Description"] --> SC
        SC["Scenario Resolver<br/>(96 concept keywords)"]
    end

    subgraph Recipes["Recipe Orchestration"]
        MW["Master Workflow<br/>(amplihack-recipe-runner)"]
        SR1["cwe-analysis"]
        SR2["terrain-plan"]
        SR3["terraform-gen"]
        SR4["compose-deploy"]
        MW --> SR1 & SR2 & SR3 & SR4
    end

    subgraph Pipeline["Data Flow Pipeline"]
        direction LR
        D2["pf-cwe<br/>Knowledge Graph<br/>(959 CWEs)"]
        D3["pf-terrain<br/>Resource Planning"]
        D4["pf-terraform<br/>HCL Generation"]
        D5[("pf-catalog<br/>Flashcard Store")]
        D6["pf-composer<br/>Killchain Compose"]
        D7["pf-deployer<br/>Azure Deploy"]
        D8["pf-validator<br/>Exploit Probes"]
        D2 --> D3 --> D4 --> D5 --> D6 --> D7 --> D8
    end

    SC --> D2

    subgraph Gym["Detection Gym (pf-gym)"]
        G1["D1-D5: Offline Detection"]
        G2["D6-D7: Reference Scenarios"]
        G3["D8-D10: Cross-Evaluation"]
        G4["D11-D12: Regression Tracking"]
        G5["D13-D15: Investigation Quality"]
        G6["Self-Improvement Loop"]
        G1 --> G2 --> G3 --> G4 --> G5
        G5 --> G6
    end

    D8 --> Gym
    G6 -->|"prompt proposals"| MW

    subgraph Agents["Detection Agents"]
        A1["Posture Mapper"]
        A2["IAM Path Analyst"]
        A3["Credential Chain Analyst"]
        A4["Misconfig Auditor"]
        A5["Attack Path Synthesizer"]
    end
    Gym --> Agents
```

## Crates

| Crate | Purpose |
|-------|---------|
| `pf-types` | Core domain types (Weakness, Killchain, Resource, etc.) |
| `pf-cwe` | CWE knowledge graph — 959 CWEs (full MITRE), OWASP Top 10:2025 complete |
| `pf-terrain` | CWE → Azure resource planning (223 CWEs, identity + infra) |
| `pf-terraform` | Terraform HCL generation (20+ Azure resource types) |
| `pf-catalog` | Content-addressed template catalog with flashcards |
| `pf-composer` | Multi-step killchain composition |
| `pf-deployer` | Azure deployment via Terraform |
| `pf-validator` | Deployment validation and exploit probes |
| `pf-eval` | L1-L12 progressive evaluation + OWASP Benchmark v1.2 (2,740 test cases) |
| `pf-gym` | D1-D15 detection evaluation harness with benchmarks |
| `pf-otel` | OpenTelemetry instrumentation (spans, metrics, LLM cost) |
| `pf-agent` | Agent runtime (trait, cards, LLM client, tools) |
| `pf-workflow` | 7 multiagent patterns (pipeline, debate, swarm, etc.) + remediation lifecycle |
| `pf-investigate` | Cloud investigation orchestrator + reports |
| `pf-improve` | Self-improvement gym-climbing loop |
| `pf-cli` | CLI binary (`powderfinger`) |

## Quick Start

```bash
# Build
cargo build

# Run tests (910+ tests)
cargo test

# Analyze a CWE
cargo run --bin powderfinger -- analyze "CWE-532"

# Generate Terraform for a CWE
cargo run --bin powderfinger -- generate CWE-287

# Compose a killchain
cargo run --bin powderfinger -- compose CWE-287 CWE-200 CWE-284 CWE-522

# Deploy to Azure
cargo run --bin powderfinger -- deploy CWE-287 CWE-200 --output-dir ./deploy

# Narrative scenario (natural language → Terraform)
cargo run --bin powderfinger -- scenario "credential theft via exposed storage keys" -a generate

# Generate + deploy in one command
cargo run --bin powderfinger -- scenario "SQL injection to privilege escalation" -a deploy

# Eval framework
cargo run --bin powderfinger -- eval --level 12

# Detection gym
cargo run --bin powderfinger -- gym all
cargo run --bin powderfinger -- gym level 8
cargo run --bin powderfinger -- gym level 13   # Investigation finding coverage
cargo run --bin powderfinger -- gym level 14   # False positive rate
cargo run --bin powderfinger -- gym level 15   # Remediation quality
cargo run --bin powderfinger -- gym benchmark all
cargo run --bin powderfinger -- gym improve

# Investigation (multi-agent cloud weakness analysis)
cargo run --bin powderfinger -- investigate patterns
cargo run --bin powderfinger -- investigate run TENANT_ID --pattern pipeline
cargo run --bin powderfinger -- investigate run TENANT_ID --pattern debate -o ./investigate

# Self-improvement loop
cargo run --bin powderfinger -- improve run --target 10
cargo run --bin powderfinger -- improve climb --target 15 --max-cycles 5
cargo run --bin powderfinger -- improve history

# OTEL dashboard
cargo run --bin powderfinger -- dashboard up
cargo run --bin powderfinger -- --otel-endpoint http://localhost:4317 investigate run TENANT_ID

# Generate all reference killchains
cargo run --bin powderfinger -- pipeline all --output-dir ./deploy

# Validate generated Terraform
cargo run --bin powderfinger -- validate ./deploy --all
```

## Scenario Command

The `scenario` command resolves natural language descriptions to CWE-backed Terraform:

```bash
# 4-pass resolution: direct CWE → OWASP category → concept keywords → fuzzy search
powderfinger scenario "buffer overflow leading to remote code execution"
powderfinger scenario "OWASP A01 broken access control"
powderfinger scenario "credential stuffing attack chain" -a generate
powderfinger scenario "data exfiltration via misconfigured storage" -a deploy
```

Supports 96 concept keywords covering injection, XSS, SSRF, deserialization, SSTI, prototype pollution, buffer overflow, and more.

## Detection Gym (pf-gym)

Progressive detection evaluation with 15 D-levels:

| Level | Test | Threshold |
|-------|------|-----------|
| D1 | CWE classification | ≥80% F1 |
| D2 | Resource localization | ≥70% accuracy |
| D3 | Phase assignment | ≥60% coverage |
| D4 | Connection detection | ≥50% recall |
| D5 | Full chain detection | ≥70% all metrics |
| D6 | Nationfirst reference scenarios | ≥60% phase coverage |
| D7 | Ridgeline reference scenarios | ≥60% phase coverage |
| D8 | Negative-case specificity | ≤5% FP rate |
| D9 | Severity calibration | ≥75% accuracy |
| D10 | Cross-evaluation (both scenarios) | ≥50% both |
| D11 | Regression detection | No score regression |
| D12 | Stability over 5+ runs | Consistent results |
| D13 | Investigation finding coverage | ≥60% CWE recall |
| D14 | False positive rate | ≤10% against clean resources |
| D15 | Remediation quality | ≥80% with ≥20 char guidance |

## Reference Killchains

Real reference killchains from MSecADAPT:

- **Nationfirst (Eval A)**: 6 chains — mailbox access, app registration abuse, role escalation, Key Vault exfiltration
- **Ridgeline (Eval B)**: 6 chains — PIM abuse, group ownership takeover, VM managed identity abuse

All 12 chains pass `terraform validate`.

## Investigation System

Multi-agent cloud weakness investigation with 7 workflow patterns:

| Pattern | Description |
|---------|-------------|
| Pipeline | Sequential: scan → extract → correlate → paths → remediate |
| Debate | Adversarial: exploit-analyst vs defense-analyst + verdict |
| Swarm | Parallel: all specialists run simultaneously, merge findings |
| Hierarchical | Lead agent delegates to specialists |
| MapReduce | Per-resource-group parallel analysis, cross-RG merge |
| Consensus | Vote-based finding validation |
| Iterative | Repeated passes until convergence |

**Static scanner**: 80 CWE-specific rules across 14 resource domains (SQL, storage, network, identity, crypto, containers, API management, messaging, monitoring, Key Vault, Cosmos DB, web apps, caching, IAM). No LLM access required — all checks are property-based.

**Investigation agents** (29 total): tenant-scanner, config-extractor, drift-detector, vuln-correlator, attack-path-builder, remediation-advisor, exploit-analyst, defense-analyst, verdict-synthesizer, posture-mapper, iam-path-analyst, credential-chain-analyst, misconfig-auditor, attack-path-synthesizer, and 15 more specialists.

**Remediation module**: Plan → Apply → Verify lifecycle with Terraform fix templates (8 known patterns: storage, SQL, Key Vault, NSG, web app, container, identity, monitoring) and az CLI commands. Status tracking from Planned through Verified/Failed/RolledBack.

**Self-improvement loop**: deploy known-vulnerable → investigate → score vs pf-gym → analyze failures → generate proposals → apply → verify no regressions

**Observability**: OpenTelemetry spans throughout the pipeline, Jaeger dashboard via `docker compose -f docker/otel-dashboard.yaml up -d`

## OWASP Coverage

**959 CWEs** in the knowledge graph, covering all OWASP Top 10:2025 categories:

| Category | CWEs |
|----------|------|
| A01 Broken Access Control | 34 |
| A02 Cryptographic Failures | 18 |
| A03 Injection | 33 |
| A04 Insecure Design | 13 |
| A05 Security Misconfiguration | 12 |
| A06 Vulnerable Components | 5 |
| A07 Auth Failures | 14 |
| A08 Data Integrity Failures | 12 |
| A09 Logging Failures | 4 |
| A10 SSRF | 1 |
| Cross-cutting | 69 |

### OWASP Benchmark v1.2

Full integration with the OWASP Benchmark (2,740 test cases across 11 CWE categories):

```bash
# Show benchmark summary
powderfinger owasp benchmark all

# Query by CWE
powderfinger owasp benchmark CWE-89

# Query by category name
powderfinger owasp benchmark "SQL injection"
```

Categories: SQL Injection (CWE-89), Command Injection (CWE-78), XSS (CWE-79), Path Traversal (CWE-22), LDAP Injection (CWE-90), Weak Crypto (CWE-327), Weak Hash (CWE-328), Weak Random (CWE-330), Trust Boundary (CWE-501), Secure Cookie (CWE-614), XPath Injection (CWE-643).

## Evaluation Framework (pf-eval)

| Level | Test | Target |
|-------|------|--------|
| L1-L2 | CWE Lookup + NL Analysis | 100%/≥80% |
| L3-L4 | Resource Planning + Misconfig | Correct types + vulns |
| L5-L6 | Terraform Generation + Validation | Valid HCL, 12/12 ✅ |
| L7-L8 | Deploy + Verify | Exploitable weakness |
| L9-L12 | Killchain Composition + Cross-Validation | All 12 chains |

## Detection Agents

29 agents across offensive and defensive operations:

| Category | Count | Key Agents |
|----------|-------|------------|
| Core (killchain generation) | 17 | cwe-analyst, terrain-planner, terraform-expert, killchain-composer, deployment-agent |
| Investigation (tenant scanning) | 12 | posture-mapper, iam-path-analyst, credential-chain-analyst, misconfig-auditor, attack-path-synthesizer, exploit-analyst, defense-analyst, verdict-synthesizer, remediation-advisor, tenant-scanner, config-extractor, drift-detector |

See [Agent Reference](https://cloud-ecosystem-security.github.io/Powderfinger/reference/agents/) for full details.

## Coding Standards

- Rust modules ≤ 400 lines
- Test coverage ≥ 70% (current: 910+ tests)
- All public types: `Serialize, Deserialize, Debug, Clone`
- `thiserror` for errors, `anyhow` only in binaries
- Never push to main — feature branch → PR → squash merge

## Dependencies

Built on the [amplihack](https://github.com/rysweet) ecosystem:
- **RustyClawd** — Agent base framework
- **amplihack-recipe-runner** — YAML workflow orchestration
- **skwaq** — CWE knowledge graph (900+ CWEs)
- **agent-kgpacks** — Knowledge graph packs

## License

MIT
