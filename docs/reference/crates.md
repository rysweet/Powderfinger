# Crate Reference

Powderfinger is organized as a Rust workspace with 16 crates. Dependencies flow left-to-right in the pipeline.

## Dependency Graph

```mermaid
graph LR
    pf-types --> pf-cwe
    pf-cwe --> pf-terrain
    pf-terrain --> pf-terraform
    pf-terraform --> pf-catalog
    pf-catalog --> pf-composer
    pf-composer --> pf-deployer
    pf-deployer --> pf-validator
    pf-validator --> pf-eval
    pf-eval --> pf-gym
    pf-gym --> pf-improve

    pf-types --> pf-agent
    pf-cwe --> pf-agent
    pf-agent --> pf-workflow
    pf-agent --> pf-investigate
    pf-workflow --> pf-investigate

    pf-otel -.-> pf-agent
    pf-otel -.-> pf-workflow
    pf-otel -.-> pf-investigate
    pf-otel -.-> pf-improve
    pf-otel -.-> pf-cli

    pf-cli --> pf-improve
    pf-cli --> pf-investigate
```

## Crate Details

### pf-types

Foundation types used across the workspace.

- `Weakness` — CWE-mapped vulnerability with severity and resource requirements
- `Killchain` — Ordered sequence of weaknesses with step connections
- `ResourcePlan` — Cloud resources needed to demonstrate a weakness
- `Severity` — Critical/High/Medium/Low enum
- `AttackTechnique` — MITRE ATT&CK technique with ID, name, and tactic
- `AttackGraph` — Directed graph of attack nodes and scored edges
- `ExploitabilityScore` — Clamped `[0.0, 10.0]` score (NaN/infinity → 0.0)
- `ComplianceFramework` — NIST 800-53, CIS Azure, PCI DSS, SOC 2
- `ComplianceControl` — Framework control with ID, title, family, and version
- `ComplianceMapping` — Collection of controls with framework query methods
- `CloudProvider` — Azure, AWS, GCP enum
- `CloudResourceType` — Provider-specific resource type wrappers

### pf-cwe

CWE knowledge graph with 959 entries.

- ATT&CK technique mapping via `technique_to_cwe()` and `cwe_to_techniques()`
- Compliance framework mapping via `cwe_to_controls()`
- OWASP category associations
- CWE family and relationship data
- Lookup by ID, keyword, or OWASP category

### pf-terrain

Maps CWEs to cloud resource requirements (Azure: 223, AWS: 50, GCP: 35 CWEs).

- `TerrainRule` — Defines which cloud resources a CWE needs
- `TerrainRegistry` — Provider-aware rule lookup
- Rules split across `catalog/mod.rs` and `catalog/ext*.rs` modules
- Multi-cloud support via `CloudProvider` selection

### pf-terraform

Generates HCL (Terraform) templates from terrain plans.

- `generate_template()` — Main entry point
- `MultiCloudGenerator` — Provider-aware template generation
- Auto-injects service plans for WebApp/FunctionApp/LogicApp
- Storage account name sanitization (no hyphens)
- Variable and output block generation
- HCL escaping for AWS/GCP generators

### pf-catalog

Flashcard-style template store.

- Caches generated templates for reuse
- Stats and listing APIs
- JSON serialization of template metadata

### pf-composer

Merges individual CWE templates into killchains and builds attack graphs.

- Resource deduplication and sharing
- Step connection creation
- Unified Terraform output with merged variables
- `graph_builder` — Killchain → AttackGraph conversion with node/edge limits
- `scoring` — Edge exploitability scoring

### pf-deployer

Deploys composed killchains to cloud providers via Terraform.

- `terraform init`, `plan`, `apply` orchestration
- Output capture and error reporting
- Rollback support
- Terraform state file protection (`0600` permissions)
- Sensitive output redaction in logs

### pf-validator

Validates deployed infrastructure with exploit probes.

- Probe catalog: HTTP, DNS, credential, RBAC probes
- Plan analysis against Terraform state
- Scoring with precision/recall/F1
- HTTP probe tests use an unbounded loopback server pattern — see
  [CI troubleshooting § HTTP probe tests](../howto/ci-troubleshooting.md#debugging-pf-validator-http-probe-tests)
- Exploit executor with ≥70% test coverage across four sibling test files
  (see [Testing Exploit Executor](../howto/testing-exploit-executor.md))

### pf-eval

Evaluation framework with OWASP integration.

- L1–L12 evaluation levels
- OWASP Benchmark test case integration
- 100% OWASP Top 10:2025 category coverage

### pf-gym

Detection evaluation gym (D1–D15).

- Progressive difficulty levels
- History tracking for regression (D11–D12)
- Investigation quality levels (D13–D15)
- Self-improvement integration

### pf-otel

OpenTelemetry instrumentation.

- `TelemetryConfig` — Endpoint, service name, traces/metrics toggles
- Span helpers for each pipeline stage
- Jaeger Docker Compose dashboard

### pf-agent

Agent framework for investigation workflows.

- `AgentCard` — Agent definition loaded from markdown files
- `AzureTool` — Azure CLI wrapper with 6 actions
- `AzureOpenAiClient` / `AnthropicClient` — HTTP LLM clients
- `Finding`, `AgentResult` — Investigation result types

### pf-workflow

Workflow pattern definitions and finding enrichment.

- 7 patterns: Pipeline, Debate, Swarm, Hierarchical, MapReduce, Consensus, Iterative
- `WorkflowDef` — Pattern-specific workflow construction
- `WorkflowResult` — Execution outcome with status and agent results
- `EnrichmentPipeline` — Pluggable finding enrichment (ATT&CK, compliance)
- `AttackEnricher` — CWE → ATT&CK technique mapping
- `ComplianceEnricher` — CWE → compliance framework control mapping

### pf-investigate

Cloud weakness investigation orchestrator.

- `InvestigationConfig` — Tenant, subscription, pattern configuration
- `StaticScanner` — 9 CWE pattern rules without LLM dependency
- Two-tier orchestrator: static scan (always) + LLM-enhanced (when available)
- Bridge to gym D13–D15 evaluation
- Report generation (JSON + Markdown)

### pf-improve

Self-improvement loop.

- `Climber` — Gym-climbing with D1–D15 scoring
- Failure analysis and prompt proposal generation
- History tracking and regression detection

### pf-cli

Command-line interface (binary crate).

- 25+ subcommands including `graph`, `findings`, `compliance`
- `--provider` flag for multi-cloud commands
- OTEL endpoint flag
- Recipe runner integration
- Investigation and improvement commands
- Embedded web dashboard (findings serve)
