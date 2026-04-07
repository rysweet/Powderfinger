# Powderfinger

> Dynamic generation of killchain resources from descriptions of weaknesses — integrated with MITRE

## Overview

Powderfinger is a multiagent Rust system that takes descriptions of security weaknesses (CWEs) or killchains and:

1. **Analyzes** the weakness via a CWE knowledge graph (900+ CWEs from MITRE)
2. **Plans** the Azure infrastructure "terrain" needed to replicate the weakness
3. **Generates** Terraform templates to provision intentionally vulnerable resources
4. **Composes** individual weakness templates into multi-step killchains
5. **Deploys** composed killchains to Azure
6. **Validates** that deployed infrastructure actually demonstrates the weakness

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Master Workflow                         │
│  (amplihack-recipe-runner YAML orchestration)            │
├──────┬──────┬──────┬──────┬──────┬──────────────────────┤
│ CWE  │Terrain│Terra-│Compo-│Deploy│Validation            │
│Analyst│Planner│form  │ser   │Agent │Agent                 │
│      │      │Expert│      │      │                       │
├──────┴──────┴──────┴──────┴──────┴──────────────────────┤
│              RustyClawd Agent Base                        │
├──────────────────────────────────────────────────────────┤
│  pf-cwe │ pf-terrain │ pf-terraform │ pf-composer │ ... │
├──────────────────────────────────────────────────────────┤
│  amplihack-memory │ agent-kgpacks │ amplihack-rs crates  │
└──────────────────────────────────────────────────────────┘
```

## Crates

| Crate | Purpose |
|-------|---------|
| `pf-types` | Core domain types (Weakness, Killchain, Resource, etc.) |
| `pf-cwe` | CWE knowledge graph and MITRE integration |
| `pf-terrain` | CWE → Azure resource planning |
| `pf-terraform` | Terraform HCL generation |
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

# Run tests
cargo test

# CLI
cargo run --bin powderfinger -- analyze "CWE-532"
cargo run --bin powderfinger -- generate CWE-532
cargo run --bin powderfinger -- compose CWE-532 CWE-522 CWE-269 CWE-94
cargo run --bin powderfinger -- eval --level 6
```

## Evaluation Framework

Progressive evaluation levels (L1-L12) measure system fitness:

| Level | Test | Target |
|-------|------|--------|
| L1 | CWE Lookup | 100% accuracy |
| L2 | CWE Analysis from NL | ≥80% accuracy |
| L3 | Resource Planning | Correct resource types |
| L4 | Misconfig Reasoning | Correct vulnerability config |
| L5 | Terraform Generation | Valid HCL output |
| L6 | Template Validation | `terraform validate` passes |
| L7-L8 | Single Weakness Deploy+Verify | Deploys and is exploitable |
| L9 | Killchain Composition | Multi-step template merges |
| L10-L12 | Full Killchain Deploy+Validate | End-to-end killchain works |

## Coding Standards

- Rust modules ≤ 400 lines
- Test coverage ≥ 70%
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
