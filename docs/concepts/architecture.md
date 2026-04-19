# Architecture

Powderfinger is a multiagent Rust system organized as a 17-crate workspace. It has **two complementary halves** — 🔴 Weakness Deployment and 🔵 Weakness Investigation — connected by a detection gym that measures and improves both.

## Design Principles

1. **Two-half symmetry** — The same CWE knowledge graph (959 CWEs) drives both sides: template generation for deployment and rule matching for investigation. A weakness you can deploy is a weakness you can detect.

2. **Pipeline composability** — Each crate handles one pipeline stage. CWE analysis, terrain planning, Terraform generation, composition, deployment, and validation are independent, testable units.

3. **Progressive evaluation** — The gym (D1–D15) provides a clear quality ladder. D1–D10 evaluate deployment quality; D13–D15 evaluate investigation quality.

4. **Multiagent patterns** — Investigation uses 7 workflow patterns (pipeline, debate, swarm, hierarchical, mapreduce, consensus, iterative) because different analysis tasks benefit from different coordination strategies.

5. **Two-tier investigation** — The orchestrator always runs a static scanner (80 CWEs, no LLM needed), then optionally enhances with LLM-powered agents. Useful results even without API keys.

6. **Compliance as enrichment** — Findings are enriched with compliance framework mappings (CIS Azure, NIST 800-53, SOC 2) using the same pattern as ATT&CK enrichment: static data in `pf-cwe`, explicit enrichment in `pf-agent`, output in SARIF + HTML. See [Compliance Mapping](compliance-mapping.md).

7. **Self-improvement** — The climber (pf-improve) creates a closed loop: gym evaluation → failure analysis → prompt proposals → re-evaluation.

8. **Cross-run memory** — Investigation findings persist in a tenant-scoped SQLite store. Each run loads prior observations as agent context, enabling progressive improvement without retraining.

## 🔴 Weakness Deployment — Data Flow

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
    Validator->>Gym: Score detection quality (D1-D10)
```

## 🔵 Weakness Investigation — Data Flow

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant Orch as Orchestrator
    participant DB as Memory Store
    participant Az as Azure API
    participant Scan as Static Scanner
    participant Agents as LLM Agents
    participant Merge as Finding Merger
    participant Remed as Remediation Planner
    participant Gym as pf-gym

    User->>CLI: powderfinger investigate run TENANT --pattern swarm
    CLI->>Orch: Create InvestigationConfig
    Orch->>DB: Load prior memory (query_for_tenant)
    DB-->>Orch: Prior findings, FPs, learnings
    Orch->>Az: az resource list (enumerate tenant)
    Az-->>Orch: Resource inventory
    Orch->>Scan: Run 80-CWE static scanner
    Scan-->>Merge: Static findings (property-based)
    Orch->>Agents: Dispatch 29 agents (chosen workflow pattern)
    Note over Agents: Agents receive memory context in system prompt
    Agents-->>Merge: Agent findings (LLM-powered)
    Merge->>Remed: Generate remediation plans
    Merge->>CLI: investigation-report.json + findings.sarif
    Note over Merge: enrich_compliance() maps findings to CIS/NIST/SOC2
    Merge->>Gym: Score investigation quality (D13-D15)
    Merge->>DB: Store new findings as memory entries
```

## Full System Architecture

```mermaid
graph TD
    subgraph RED["🔴 Weakness Deployment"]
        Input[CWE / OWASP / Description] --> KG[CWE Knowledge Graph<br/>959 CWEs]
        KG --> TP[Terrain Planner<br/>223 CWEs]
        TP --> TFG[Terraform Generator]
        TFG --> CAT[Template Catalog]
        CAT --> COMP[Killchain Composer]
        COMP --> DEP[Azure Deployer]
        DEP --> VAL[Exploit Validator]
    end

    subgraph BLUE["🔵 Weakness Investigation"]
        Tenant[Azure Tenant] --> ENUM[Resource Enumeration]
        MEM[Memory Store<br/>SQLite · per-tenant] -.->|prior context| AGTS
        ENUM --> SCAN[Static Scanner<br/>80 CWEs · 14 domains]
        ENUM --> AGTS[Investigation Agents<br/>29 agents · 7 patterns]

        SCAN --> MERG[Finding Merger]
        AGTS --> MERG
        MERG --> CHOKE[Choke-Point Analysis<br/>stub]
        CHOKE -.-> REM[Remediation Planner<br/>8 fix patterns]
        MERG --> RPT[Report Generator<br/>JSON · Markdown · SARIF]
        MERG -.->|new findings| MEM
    end

    KG -.->|shared CWE graph| SCAN

    subgraph GYM["⚖️ Detection Gym"]
        D1["D1-D5: Offline"]
        D6["D6-D10: Scenarios<br/>Nationfirst · Ridgeline"]
        D13["D13-D15: Investigation<br/>Coverage · FP Rate · Remediation"]
        IMP[Self-Improvement Loop]
        D1 --> D6
        D13 --> IMP
    end

    VAL --> D1
    MERG --> D13
    IMP -->|improved prompts| AGTS

    subgraph RECIPES["Recipe Orchestration"]
        MW[amplihack-recipe-runner]
        MW --> R1[cwe-analysis]
        MW --> R2[terrain-plan]
        MW --> R3[terraform-gen]
        MW --> R4[investigate]
    end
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
- **pf-workflow** — 7 multiagent patterns + remediation lifecycle + [cross-run memory](cross-run-memory.md), depends on pf-types, pf-agent, pf-otel
- **pf-runtime** — Runtime threat detection from Azure Activity Logs + Entra ID Sign-in Logs (22 rules across 4 domains), depends on pf-types
- **pf-investigate** — Investigation orchestrator (static scanner + agent dispatch), depends on pf-agent + pf-workflow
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

The `pf-cwe` crate maintains a knowledge graph of 959 CWEs (full MITRE Research Concepts, View 1000) with:

- **Weakness metadata**: Description, severity, affected platforms
- **Hierarchy**: Pillar → Class → Base → Variant relationships
- **Categories**: 23 domains (injection, access-control, cryptography, memory, etc.)
- **ATT&CK mapping**: `technique_to_cwe()` maps MITRE techniques to CWE IDs
- **OWASP mapping**: 100% OWASP Top 10:2025 + Benchmark v1.2 (2,740 test cases)
- **Azure mapping**: 237 CWEs with Azure resource type associations
- **Compliance mapping**: ~30 CWEs mapped to CIS Azure, NIST 800-53, and SOC 2 controls

## Investigation Architecture

The investigation system uses a pluggable pattern system with two tiers:

**Tier 1 — Static Scanner** (always runs, no LLM needed):
- 80 CWE-specific rules across 14 Azure resource domains
- Property-based checks against `az resource` output
- Deterministic, fast, zero cost

**Tier 2 — LLM Agents** (when API keys available):
- 29 specialist agents with domain expertise
- 7 workflow patterns for different analysis strategies
- Findings merged with static results, deduplicated

```mermaid
graph TD
    Config[InvestigationConfig] --> Orchestrator
    Orchestrator --> AzEnum[Azure Enumeration]
    AzEnum -->|"az resource list"| Resources

    Resources --> Scanner[Static Scanner<br/>80 CWEs · 14 domains]
    Scanner --> StaticFindings[Static Findings]

    Resources --> Pattern{Workflow Pattern}
    Pattern -->|pipeline| Pipeline[Sequential Agents]
    Pattern -->|swarm| Swarm[Parallel Agents]
    Pattern -->|debate| Debate[Adversarial Agents]
    Pattern -->|consensus| Consensus[Voting Agents]
    Pipeline & Swarm & Debate & Consensus --> AgentFindings[Agent Findings]

    StaticFindings --> Merge[Finding Merger + Dedup]
    AgentFindings --> Merge

    Merge --> Remed[Remediation Planner]
    Merge --> Report[Investigation Report]
    Merge --> Gym[Gym Evaluation]
    Gym --> D13[D13: Coverage ≥60%]
    Gym --> D14[D14: FP Rate ≤10%]
    Gym --> D15[D15: Remediation ≥80%]
```

## OTEL Instrumentation

OpenTelemetry spans are embedded in 5 workspace crates using `#[tracing::instrument]`. The `pf-otel` crate provides:

- Configurable exporter (gRPC to any OTEL collector)
- Span helpers with semantic attributes
- Docker Compose dashboard with Jaeger

This enables end-to-end trace visibility across both halves of the pipeline.
