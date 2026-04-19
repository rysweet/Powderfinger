# Crate Reference

Powderfinger is organized as a Rust workspace with 17 crates. Dependencies flow left-to-right in the pipeline.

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

    pf-types --> pf-runtime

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
- `ResourcePlan` — Azure resources needed to demonstrate a weakness
- `Severity` — Critical/High/Medium/Low enum
- `AttackGraph` — Scored attack path graph built from a killchain, with DOT/Mermaid/JSON rendering
- `AttackNode` — Graph node with exploitability score, CWE mapping, and phase classification
- `AttackEdge` — Directed edge representing data flow between attack steps
- `ComplianceFramework` — Framework identity (name, version, description)
- `ComplianceMapping` — CWE-to-control binding with rationale
- `ComplianceSummary` — Roll-up of controls covered vs total per framework

### pf-cwe

CWE knowledge graph with 959 entries.

- ATT&CK technique mapping via `technique_to_cwe()`
- Compliance mapping via `compliance_for_cwe()` and `cwes_for_framework()`
- OWASP category associations
- CWE family and relationship data
- Lookup by ID, keyword, or OWASP category

### pf-terrain

Maps CWEs to Azure resource requirements (223 CWEs with terrain rules).

- `TerrainRule` — Defines which Azure resources a CWE needs
- Rules split across `catalog/mod.rs` and `catalog/ext*.rs` modules
- Supports 22+ CWEs with direct terrain rules, more via inference

### pf-terraform

Generates HCL (Terraform) templates from terrain plans.

- `generate_template()` — Main entry point
- Auto-injects service plans for WebApp/FunctionApp/LogicApp
- Storage account name sanitization (no hyphens)
- Variable and output block generation

### pf-catalog

Flashcard-style template store.

- Caches generated templates for reuse
- Stats and listing APIs
- JSON serialization of template metadata

### pf-composer

Merges individual CWE templates into killchains.

- Resource deduplication and sharing
- Step connection creation
- Unified Terraform output with merged variables

### pf-deployer

Deploys composed killchains to Azure via Terraform.

- `terraform init`, `plan`, `apply` orchestration
- Output capture and error reporting
- Rollback support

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

Workflow pattern definitions and cross-run memory.

- 7 patterns: Pipeline, Debate, Swarm, Hierarchical, MapReduce, Consensus, Iterative
- `WorkflowDef` — Pattern-specific workflow construction
- `WorkflowResult` — Execution outcome with status and agent results
- `memory::MemoryStore` — SQLite-backed cross-run memory for persisting findings, false positives, and agent learnings across investigation runs ([API reference](memory-api.md))

### pf-investigate

Cloud weakness investigation orchestrator.

- `InvestigationConfig` — Tenant, subscription, pattern configuration
- `StaticScanner` — 80 CWE-specific rules across 14 domains without LLM dependency
- Two-tier orchestrator: static scan (always) + LLM-enhanced (when available)
- [Cross-run memory](../concepts/cross-run-memory.md) integration: loads prior findings at start, stores new findings at end
- [Choke-point analysis](../concepts/choke-point-analysis.md): identifies high-impact convergence nodes in the attack graph for remediation prioritization
- Attack graph visualization (Cytoscape.js HTML) and composite risk scoring (0–100)
- Bridge to gym D13–D15 evaluation
- Report generation (JSON + Markdown)

### pf-improve

Self-improvement loop.

- `Climber` — Gym-climbing with D1–D15 scoring
- Failure analysis and prompt proposal generation
- History tracking and regression detection

### pf-runtime

Runtime threat detection from Azure Activity Logs and Entra ID Sign-in Logs.

- `AzureMonitorClient` — Azure Monitor REST API client for log retrieval
- `DetectionEngine` — Evaluates 22 rules across 4 domains against log entries
- `DetectionRule` trait — Interface for pluggable detection rules
- `Finding` — Security finding with severity, MITRE techniques, and evidence
- 4 rule domains: identity (5 rules), RBAC (6 rules), resource (6 rules), network (5 rules)
- Rules cover: impossible travel, credential stuffing, brute force, MFA fatigue, legacy auth,
  role assignment burst, owner escalation, custom role abuse, cross-subscription writes,
  policy exemptions, scope widening, Key Vault enumeration, diagnostic deletion,
  resource group deletion, storage exfil, soft-delete purge, public container access,
  NSG allow-all, firewall rule open, public IP creation, VNet peering, DNS exfiltration

### pf-watcher — continuous module

The `continuous` module in pf-watcher implements the continuous validation loop:

- `ContinuousConfig` — Tenant, pattern, interval, snapshot directory, retention
- `SnapshotStore` — On-disk JSON store with save, load, list, latest, and prune
- `ContinuousValidator<R>` — Orchestrates the investigate → snapshot → diff loop
- `diff_snapshots()` — Produces `DeltaReport` with new/resolved/regression classification
- `InvestigationRunner` trait — Abstraction for running investigations (implemented by pf-cli)

### pf-cli

Command-line interface (binary crate).

- 20+ subcommands
- OTEL endpoint flag
- Recipe runner integration
- Investigation, improvement, and continuous validation (`watch`) commands
- `report dashboard` — Interactive HTML dashboard generator from SARIF findings
- `report attack-paths` — attack path graph visualization with exploitability scoring
