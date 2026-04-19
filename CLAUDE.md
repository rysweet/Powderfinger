# Powderfinger — LM Configuration

## Project Overview
Powderfinger is a Rust multiagent system for dynamic killchain generation from CWE descriptions.
It generates Terraform templates that deploy intentionally vulnerable Azure infrastructure for security testing.

## Architecture
- **Workspace**: 22 Rust crates in `crates/`
- **Agent definitions**: Markdown files in `agents/`
- **Workflows**: amplihack-recipe-runner YAML in `recipes/`
- **Template catalog**: Generated Terraform in `templates/`
- **Evaluation**: L1-L12 progressive eval in `pf-eval`

## Coding Standards
- Rust modules MUST be ≤ 400 lines
- Test coverage MUST be ≥ 70%
- All public types derive `Serialize, Deserialize, Debug, Clone`
- Use `thiserror` for error types, `anyhow` only in binaries
- Follow amplihack patterns: small modules, clear ownership, serde everywhere

## Build & Test
```bash
cargo build                    # Build all crates
cargo test                     # Run all tests
cargo clippy -- -D warnings    # Lint
cargo fmt --check              # Format check
```

## Crate Dependency Order
```
Leaf crates (no pf- deps):  pf-types, pf-otel, pf-prompts, pf-watcher

pf-types ─→ pf-cwe ─→ pf-terrain ─→ pf-terraform ─→ pf-catalog ─→ pf-composer ─→ pf-deployer
                   └→ pf-rule-scaffold                                              ↓
pf-types ─→ pf-aws                                                           pf-validator
pf-types ─→ pf-runtime                                                            ↓
                                                                              pf-eval ─→ pf-gym
pf-types + pf-cwe + pf-otel + pf-prompts ─→ pf-agent ─→ pf-workflow ─→ pf-investigate
                                                                           ↓           ↓
                                                                    pf-shift-left   pf-improve

All above ─→ pf-cli (binary, depends on all crates)
```

## Domain Model
- **Weakness**: A CWE-mapped vulnerability with resource requirements and Terraform template
- **Killchain**: Ordered sequence of weaknesses with step connections
- **ResourcePlan**: Azure resources needed to demonstrate a weakness
- **TerraformTemplate**: Generated HCL files for provisioning

## Agent Definitions
Located in `agents/`. Each is a markdown file with system prompt, skills, and interaction patterns.
Agents are based on RustyClawd and invoked via amplihack-recipe-runner workflows.
