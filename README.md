# Powderfinger

> Dynamic generation of killchain resources from descriptions of weaknesses — integrated with MITRE

## Overview

Powderfinger is a multiagent Rust system that takes descriptions of security weaknesses (CWEs) or killchains and:

1. **Analyzes** the weakness via a CWE knowledge graph (151 CWEs, ATT&CK technique mapping)
2. **Plans** the Azure infrastructure "terrain" needed to replicate the weakness (100 CWEs with terrain rules)
3. **Generates** Terraform templates to provision intentionally vulnerable resources
4. **Composes** individual weakness templates into multi-step killchains
5. **Deploys** composed killchains to Azure
6. **Validates** that deployed infrastructure actually demonstrates the weakness
7. **Orchestrates** via YAML recipe workflows (amplihack-recipe-runner pattern)

## Architecture

```mermaid
graph TD
    subgraph Recipes["Recipe Orchestration"]
        MW["Master Workflow<br/>(amplihack-recipe-runner)"]
        SR1["cwe-analysis<br/>sub-recipe"]
        SR2["terrain-plan<br/>sub-recipe"]
        SR3["terraform-gen<br/>sub-recipe"]
        SR4["compose-deploy<br/>sub-recipe"]
        MW --> SR1 & SR2 & SR3 & SR4
    end

    subgraph Agents["RustyClawd Agents"]
        A1["CWE Analyst"]
        A2["Terrain Planner"]
        A3["Terraform Expert"]
        A4["Composer"]
        A5["Deploy Agent"]
        A6["Validation Agent"]
    end
    SR1 --> A1
    SR2 --> A2
    SR3 --> A3
    SR4 --> A4 & A5

    subgraph Data["Data Flow Pipeline"]
        direction LR
        D1["CWE Input"] --> D2["pf-cwe<br/>Knowledge Graph<br/>(100 CWEs)"]
        D2 --> D3["pf-terrain<br/>Resource Planning"]
        D3 --> D4["pf-terraform<br/>HCL Generation"]
        D4 --> D5[("pf-catalog<br/>Flashcard Store")]
        D5 --> D6["pf-composer<br/>Killchain Compose"]
        D6 --> D7["pf-deployer<br/>Azure Deploy"]
        D7 --> D8["pf-validator<br/>Validation Probes"]
    end

    subgraph Lib["Killchain Library"]
        KL["31 Attack Patterns<br/>9 Categories<br/>(CT · PE · LM · DE · RW · IT · AA · SC · CI)"]
    end

    A1 --> D2
    A2 --> D3
    A3 --> D4
    A4 --> D6
    A5 --> D7
    A6 --> D8

    D8 -->|"feedback loop"| D3
    KL --> D6

    subgraph Eval["Progressive Evaluation (L1-L12)"]
        EV["pf-eval"]
    end
    D8 --> EV
    EV -->|"fitness signal"| MW
```

## Crates

| Crate | Purpose |
|-------|---------|
| `pf-types` | Core domain types (Weakness, Killchain, Resource, etc.) |
| `pf-cwe` | CWE knowledge graph and MITRE integration |
| `pf-terrain` | CWE → Azure resource planning (100 CWEs, identity + infra) |
| `pf-terraform` | Terraform HCL generation (20+ Azure resource types) |
| `pf-catalog` | Content-addressed template catalog |
| `pf-composer` | Multi-step killchain composition |
| `pf-deployer` | Azure deployment via Terraform |
| `pf-validator` | Deployment validation probes |
| `pf-eval` | L1-L12 progressive evaluation framework |
| `pf-cli` | CLI binary (`powderfinger`) |

## Quick Start

```bash
# Build
cargo build

# Run tests (281 tests, ~87% coverage)
cargo test

# CLI
cargo run --bin powderfinger -- analyze "CWE-532"
cargo run --bin powderfinger -- generate CWE-287
cargo run --bin powderfinger -- compose CWE-287 CWE-200 CWE-284 CWE-522
cargo run --bin powderfinger -- deploy CWE-287 CWE-200 --output-dir ./deploy
cargo run --bin powderfinger -- eval --level 12

# Generate all reference killchains
cargo run --bin powderfinger -- pipeline all --output-dir ./deploy

# Validate generated Terraform
cargo run --bin powderfinger -- validate ./deploy --all

# Recipe runner (YAML workflow execution)
cargo run --bin powderfinger -- recipe list
cargo run --bin powderfinger -- recipe show cwe-analysis
cargo run --bin powderfinger -- recipe run cwe-analysis --var input=CWE-532 --execute
```

## Reference Killchains

Powderfinger includes real reference killchains from MSecADAPT:

- **Nationfirst (Eval A)**: 6 kill chains (S1-EX-01/02, S1-PA-01/02, S1-KV-01/02) — mailbox access, app registration abuse, role escalation, Key Vault exfiltration
- **Ridgeline (Eval B)**: 6 kill chains (S2-EX-01/02, S2-PA-01/02, S2-KV-01/02) — PIM abuse, group ownership takeover, VM managed identity abuse

Each chain maps ATT&CK techniques to CWEs, plans terrain, generates Terraform, and composes into deployable killchains.

## Supported Resources

**Infrastructure**: ResourceGroup, KeyVault, WebApp, FunctionApp, StorageAccount, SqlDatabase, LogAnalytics, VirtualNetwork, Subnet, ManagedIdentity, RoleAssignment

**Identity (Entra ID)**: EntraIdUser, EntraIdGroup, AppRegistration, EntraIdDirectoryRole, ExchangeOnlineMailbox, LogicApp, PimRoleAssignment, AccessPolicy

## Evaluation Framework

Progressive evaluation levels (L1-L12) measure system fitness:

| Level | Test | Target |
|-------|------|--------|
| L1 | CWE Lookup | 100% accuracy |
| L2 | CWE Analysis from NL | ≥80% accuracy |
| L3 | Resource Planning | Correct resource types |
| L4 | Misconfig Reasoning | Correct vulnerability config |
| L5 | Terraform Generation | Valid HCL output |
| L6 | Template Validation | `terraform validate` passes (12/12 chains ✅) |
| L7-L8 | Single Weakness Deploy+Verify | Deploys and is exploitable |
| L9 | Killchain Composition | Multi-step template merges |
| L10 | Nationfirst Killchain | All 6 chains generate correctly |
| L11 | Ridgeline Killchain | All 6 chains generate correctly |
| L12 | Cross-Killchain Validation | All 12 chains, dedup, HCL valid |

## Coding Standards

- Rust modules ≤ 400 lines
- Test coverage ≥ 70% (current: ~87%)
- All public types: `Serialize, Deserialize, Debug, Clone`
- `thiserror` for errors, `anyhow` only in binaries

## Dependencies

Built on the [amplihack](https://github.com/rysweet) ecosystem:
- **RustyClawd** — Agent base framework
- **amplihack-recipe-runner** — YAML workflow orchestration
- **skwaq** — CWE knowledge graph (900+ CWEs)
- **agent-kgpacks** — Knowledge graph packs
- **amplihack-memory-lib** — Agent memory system
- **amplihack-rs** — Rust crate ecosystem (security, safety, fleet, hive, remote)

## License

MIT
