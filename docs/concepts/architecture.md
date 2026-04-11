# Architecture

Powderfinger is a multiagent Rust system organized as a 16-crate workspace. This document explains the design decisions and how the pieces fit together.

## Design Principles

1. **Pipeline composability** — Each crate handles one pipeline stage. CWE analysis, terrain planning, Terraform generation, composition, deployment, and validation are independent, testable units.

2. **Progressive evaluation** — The gym (D1–D15) provides a clear quality ladder. Each level tests a specific capability, from basic CWE classification to cross-scenario regression tracking.

3. **Multiagent patterns** — Investigation uses 7 workflow patterns (pipeline, debate, swarm, hierarchical, mapreduce, consensus, iterative) because different analysis tasks benefit from different coordination strategies.

4. **Two-tier execution** — The investigation orchestrator always runs a static scanner (no LLM needed), then optionally enhances with LLM-powered agents. This ensures useful results even without API keys.

5. **Self-improvement** — The climber (pf-improve) creates a closed loop: gym evaluation → failure analysis → prompt proposals → re-evaluation. Agents get better over time.

## Data Flow

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant CWE as pf-cwe
    participant Terrain as pf-terrain
    participant TF as pf-terraform
    participant Composer as pf-composer
    participant Deployer as pf-deployer
    participant Validator as pf-validator
    participant Gym as pf-gym

    User->>CLI: powderfinger pipeline nationfirst
    CLI->>CWE: Resolve CWE-532, CWE-522, CWE-269...
    CWE->>Terrain: Weakness → ResourcePlan
    Terrain->>TF: ResourcePlan → HCL template
    TF->>Composer: Merge templates → killchain
    Composer->>Deployer: Deploy to Azure
    Deployer->>Validator: Run exploit probes
    Validator->>Gym: Score detection quality
    Gym->>CLI: D1-D15 results
```

## Crate Architecture

The workspace follows a strict dependency order. Each crate depends only on crates to its left:

```
pf-types → pf-cwe → pf-terrain → pf-terraform → pf-catalog
    → pf-composer → pf-deployer → pf-validator → pf-eval → pf-gym → pf-improve
```

Orthogonal crates:

- **pf-otel** — Instrumentation, depends on nothing project-specific
- **pf-agent** — Agent framework, depends on pf-types, pf-cwe, pf-otel
- **pf-workflow** — Pattern definitions, depends on pf-types, pf-agent, pf-otel
- **pf-investigate** — Investigation orchestrator, depends on pf-agent + pf-workflow
- **pf-cli** — Binary crate, depends on everything

## Module Size Discipline

Every Rust module is ≤ 400 lines. When a module approaches the limit, tests are extracted to a separate file using:

```rust
#[cfg(test)]
#[path = "module_tests.rs"]
mod tests;
```

This keeps production code readable while maintaining comprehensive test coverage.

## CWE Knowledge Graph

The `pf-cwe` crate maintains a knowledge graph of 215 CWEs with:

- **Weakness metadata**: Description, severity, affected platforms
- **ATT&CK mapping**: `technique_to_cwe()` maps MITRE techniques to CWE IDs
- **OWASP mapping**: Every OWASP Top 10:2025 category is covered
- **Family relationships**: Parent/child CWE relationships for inference

## Investigation Architecture

The investigation system uses a pluggable pattern system:

```mermaid
graph TD
    Config[InvestigationConfig] --> Orchestrator
    Orchestrator --> AzEnum[Azure Enumeration]
    AzEnum -->|"az resource list"| Resources
    AzEnum -->|fallback| SampleResources[Sample Resources]

    Resources --> Scanner[Static Scanner]
    Scanner -->|9 CWE rules| StaticFindings[Static Findings]

    Resources --> Agents[LLM Agents]
    Agents -->|when available| LLMFindings[LLM Findings]

    StaticFindings --> Merge[Finding Merger]
    LLMFindings --> Merge
    Merge --> Bridge[Gym Bridge]
    Bridge --> D13[D13: Coverage]
    Bridge --> D14[D14: FP Rate]
    Bridge --> D15[D15: Remediation]

    Merge --> Report[Investigation Report]
```

## OTEL Instrumentation

OpenTelemetry spans are embedded in 5 workspace crates using `#[tracing::instrument]`. The `pf-otel` crate provides:

- Configurable exporter (gRPC to any OTEL collector)
- Span helpers with semantic attributes
- Docker Compose dashboard with Jaeger

This enables end-to-end trace visibility across the entire pipeline, from CWE analysis through deployment and validation.
