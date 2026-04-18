# Design Consolidation: Powderfinger v2 Competitive Features

**Parent Documents**:
- [Architecture Design](competitive-features-v2.md)
- [API Design](api-design-v2.md)
- [Security Requirements](security-requirements-v2.md)

**Issues**: #218, #219, #220, #221, #222, #223 (roadmap)
**Date**: 2026-04-18
**Status**: Consolidated — canonical reference for implementation

---

## 1. Purpose

This document consolidates the architecture design, API specification, and security requirements into a single implementation reference. It resolves conflicts between the three documents, establishes canonical type definitions, and provides the definitive implementation plan.

**Rule**: When any parent document conflicts with this consolidation, this document wins.

---

## 2. Resolved Conflicts

### 2.1 ComplianceControl — `framework_version` Field

**Conflict**: Architecture doc places version on `ComplianceFramework` enum. API doc omits version entirely. Security doc requires `framework_version` on `ComplianceControl`.

**Resolution**: Add `framework_version: String` to `ComplianceControl` (security doc wins). This field gets `#[serde(default)]` for backward compatibility.

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Framework version, e.g., "rev5" for NIST 800-53, "2.0" for CIS Azure.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework_version: String,
}
```

### 2.2 Dashboard Frontend Stack

**Conflict**: Architecture says "vanilla JS + Pico CSS + Chart.js (CDN or embedded)". Open questions recommend htmx. Security requires CSP `default-src 'self'` and forbids CDN loads.

**Resolution**: **Vanilla JS + Pico CSS + Chart.js, all embedded** via `rust-embed`. No CDN. No htmx (adds server complexity for a local tool). Security's `default-src 'self'` CSP is enforced.

### 2.3 Dashboard Export Endpoint

**Conflict**: API doc defines `GET /api/export/:format` then states "All responses are JSON."

**Resolution**: Export endpoint returns HTML (Content-Type: `text/html`) or binary (PDF). Carve out `/api/export/*` from the "all JSON" rule. Document the exception.

### 2.4 `build_attack_graph` Fallibility

**Conflict**: Architecture and API define `build_attack_graph` as infallible. Security requires node/edge caps that return errors on oversized inputs.

**Resolution**: Make graph construction return `Result`:

```rust
pub fn build_attack_graph(killchain: &Killchain) -> Result<AttackGraph, GraphError>;
pub fn build_composite_graph(
    killchains: &[Killchain],
    name: impl Into<String>,
) -> Result<AttackGraph, GraphError>;

#[derive(Debug, thiserror::Error)]
pub enum GraphError {
    #[error("graph exceeds maximum node count ({0} > {1})")]
    TooManyNodes(usize, usize),
    #[error("graph exceeds maximum edge count ({0} > {1})")]
    TooManyEdges(usize, usize),
    #[error("cycle detected at node {0}")]
    CycleDetected(String),
}
```

Default limits: 1,000 nodes, 5,000 edges (SEC-GRAPH-3). `compute_critical_paths` enforces DFS depth 100 and visited-set 10,000 (SEC-GRAPH-1).

### 2.5 `ComplianceMapping` Method Name

**Conflict**: Architecture uses `framework_names()`. API uses `frameworks()`.

**Resolution**: Use `frameworks()` (returns `Vec<&ComplianceFramework>`, more useful than names).

### 2.6 `MultiCloudGenerator::generate` Signature

**Conflict**: Architecture returns bare `TerraformTemplate`. API returns `Result<TerraformTemplate, TerraformError>`.

**Resolution**: Use `Result` (API doc wins). Provider mismatch is an error, not a panic.

```rust
pub fn generate(
    &self,
    plan: &ResourcePlan,
    provider: &CloudProvider,
) -> Result<TerraformTemplate, TerraformError>;
```

### 2.7 `AttackGraph::compute_critical_paths` Signature

**Conflict**: Architecture takes no args. API takes `max_paths: usize`.

**Resolution**: Take `max_paths` (API doc wins). Default: 10.

### 2.8 `EnrichmentPipeline::add` Return Type

**Conflict**: Architecture returns `()`. API returns `&mut Self`.

**Resolution**: Return `&mut Self` for builder chaining (API doc wins).

### 2.9 `ExploitabilityScore::new` — NaN/Infinity Handling

**Conflict**: API mentions NaN only. Security requires both NaN and infinity → 0.0.

**Resolution**: All non-finite values (NaN, +inf, -inf) become 0.0 (security doc wins). This aligns with the NaN-handling convention established in `merge.rs`.

---

## 3. Canonical Type Registry

All type definitions below are **authoritative**. They incorporate resolutions from §2.

### 3.1 New Modules in `pf-types`

| Module | Types | LOC |
|--------|-------|-----|
| `attack.rs` | `AttackTechnique` | ~80 |
| `attack_graph.rs` | `AttackGraph`, `AttackNode`, `AttackNodeType`, `AttackEdge`, `ExploitabilityScore`, `AttackComplexity`, `AttackPath` | ~250 |
| `compliance.rs` | `ComplianceFramework`, `ComplianceControl`, `ComplianceMapping` | ~80 |

### 3.2 Extended Modules in `pf-types`

| Module | Additions |
|--------|-----------|
| `resource.rs` | `CloudProvider`, `CloudResourceType`, `AwsResourceType`, `GcpResourceType`, `ResourceCategory` |
| `weakness.rs` | `attack_techniques: Vec<AttackTechnique>` field |

### 3.3 New Modules in Other Crates

| Crate | Module | Purpose |
|-------|--------|---------|
| `pf-cwe` | `attack_mapping.rs` | CWE→ATT&CK lookup (~300 LOC) |
| `pf-cwe` | `compliance_data.rs` | CWE→compliance lookup (~400 LOC) |
| `pf-workflow` | `enrichment.rs` | FindingEnricher trait + pipeline (~100 LOC) |
| `pf-composer` | `graph_builder.rs` | Killchain→AttackGraph conversion (~200 LOC) |
| `pf-composer` | `scoring.rs` | Edge exploitability scoring (~150 LOC) |
| `pf-cli` | `graph_cmd.rs` | Graph render/paths/validate CLI (~200 LOC) |
| `pf-cli` | `dashboard_cmd.rs` | Dashboard serve/import/trends CLI (~150 LOC) |
| `pf-cli` | `dashboard_api.rs` | REST API routes via axum (~250 LOC) |
| `pf-cli` | `dashboard_store.rs` | SQLite persistence (~200 LOC) |
| `pf-cli` | `static/` | Embedded HTML/JS/CSS (~400 LOC) |

### 3.4 `pf-types/src/lib.rs` — Updated Module Registry

```rust
pub mod attack;        // NEW
pub mod attack_graph;  // NEW
pub mod compliance;    // NEW
pub mod error;
pub mod killchain;
pub mod resource;      // EXTENDED
pub mod terraform;
pub mod validation;
pub mod weakness;      // EXTENDED

pub use attack::*;
pub use attack_graph::*;
pub use compliance::*;
pub use error::*;
pub use killchain::*;
pub use resource::*;
pub use terraform::*;
pub use validation::*;
pub use weakness::*;
```

### 3.5 `MergedFinding` — Unified Extension

```rust
pub struct MergedFinding {
    // ... all existing fields unchanged ...

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,

    #[serde(default, skip_serializing_if = "ComplianceMapping::is_empty")]
    pub compliance: ComplianceMapping,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<CloudProvider>,
}
```

---

## 4. Security Controls Integration

Security requirements from the security review are integrated directly into the implementation plan below. Each task includes its required security controls.

### 4.1 Dashboard Security (Highest Risk Surface)

| Control | Requirement | Where |
|---------|-------------|-------|
| SEC-DASH-1 | Bind to `127.0.0.1` only | `dashboard_cmd.rs` |
| SEC-DASH-2 | Parameterized SQL only | `dashboard_store.rs` |
| SEC-DASH-3 | HTML entity escaping (use `textContent`) | `static/` JS |
| SEC-DASH-4 | SARIF import: ≤50MB, valid JSON, schema check | `dashboard_store.rs` |
| SEC-DASH-5 | Security headers (CSP, X-Frame-Options, etc.) | `dashboard_api.rs` |
| SEC-DASH-6 | Content-Type validation, body size limit | `dashboard_api.rs` |
| SEC-DASH-7 | DB file permissions `0600` | `dashboard_store.rs` |

### 4.2 Graph Security

| Control | Requirement | Where |
|---------|-------------|-------|
| SEC-GRAPH-1 | DFS depth ≤100, visited ≤10,000 | `attack_graph.rs` |
| SEC-GRAPH-2 | Escape labels in Mermaid/DOT/HTML output | `attack_graph.rs` |
| SEC-GRAPH-3 | Cap: ≤1,000 nodes, ≤5,000 edges | `graph_builder.rs` |
| SEC-GRAPH-4 | Non-finite scores → 0.0 | `attack_graph.rs` |

### 4.3 Multi-Cloud Security

| Control | Requirement | Where |
|---------|-------------|-------|
| SEC-CLOUD-1 | tfstate permissions `0600`, redact sensitive outputs | `pf-deployer` |
| SEC-CLOUD-2 | Least-privilege IAM in all templates | `pf-terraform` |
| SEC-CLOUD-3 | Unknown enum variants fail deserialization | `pf-types` |
| SEC-CLOUD-4 | Standard credential chain, no caching | `pf-deployer` |
| SEC-CLOUD-5 | Validate auth before scan starts | `pf-cli` |
| SEC-CLOUD-6 | HCL escaping for AWS/GCP generators | `pf-terraform` |

### 4.4 Cross-Cutting Security

| Control | Requirement | Where |
|---------|-------------|-------|
| SEC-01 | Input validation at all trust boundaries | All crates |
| SEC-02 | Redact sensitive data from logs/output | `pf-deployer` |
| SEC-03 | Document minimum cloud permissions | `docs/` |
| SEC-04 | Size limits on deserialization of external input | All crates |
| SEC-ATT-1 | Validate technique ID format | `pf-types` |
| SEC-ATT-2 | Known ATT&CK tactic values | `pf-types` |
| SEC-ATT-3 | Don't overwrite agent-provided enrichment | `pf-workflow` |
| SEC-COMP-1 | Framework version on all controls | `pf-types` |
| SEC-COMP-2 | Disclaimer in compliance reports | `pf-cli` |
| SEC-COMP-3 | No CIS copyrighted text | `pf-cwe` |

---

## 5. Implementation Plan

### 5.1 Delivery Phases

```
Phase A (parallel — no cross-dependencies):
  ├─ #218 ATT&CK mapping       ~800 LOC   ← pf-types, pf-cwe, pf-workflow, pf-shift-left, pf-composer
  └─ #221 Compliance mapping    ~1000 LOC  ← pf-types, pf-cwe, pf-workflow, pf-shift-left, pf-cli

Phase B (after Phase A — uses enriched findings):
  └─ #220 Attack path graph     ~1200 LOC  ← pf-types, pf-composer, pf-cli

Phase C (after Phase A — uses enriched findings in dashboard):
  └─ #219 SARIF dashboard       ~1500 LOC  ← pf-cli, pf-catalog

Phase D (independent, long-running — can start anytime):
  └─ #222 Multi-cloud
      ├─ D1: Cloud-agnostic types  ~800 LOC   ← pf-types
      ├─ D2: AWS terrain+terraform ~1200 LOC  ← pf-terrain, pf-terraform, pf-cwe
      └─ D3: GCP support           ~1000 LOC  ← pf-terrain, pf-terraform, pf-cwe
```

### 5.2 Security Implementation Priority

Within each phase, security controls are implemented **first** (not as follow-up):

1. SEC-DASH-1 (localhost bind) — before any dashboard HTTP code
2. SEC-CLOUD-1 (tfstate protection) — before any multi-cloud deploy
3. SEC-DASH-2 (parameterized SQL) — at `DashboardStore::open()` time
4. SEC-GRAPH-1/3 (limits) — in `GraphError` type, checked at construction

### 5.3 Per-Feature Task Breakdown

#### Feature #218: MITRE ATT&CK Mapping

| # | Task | Crate | LOC | Security |
|---|------|-------|-----|----------|
| 1 | Add `AttackTechnique` type with ID validation | pf-types | 80 | SEC-ATT-1, SEC-ATT-2 |
| 2 | Extend `Weakness` with `attack_techniques` field | pf-types | 20 | Serde default |
| 3 | Create CWE→ATT&CK mapping table | pf-cwe | 300 | Static data, not external |
| 4 | Add `AttackEnricher` to enrichment pipeline | pf-workflow | 80 | SEC-ATT-3 |
| 5 | Extend Defender payload with ATT&CK refs | pf-shift-left | 30 | — |
| 6 | Add ATT&CK metadata to killchain steps | pf-composer | 30 | — |
| 7 | Unit tests (≥70% coverage) | All | 100 | SEC-ATT-1 tests |

#### Feature #221: Compliance Framework Mapping

| # | Task | Crate | LOC | Security |
|---|------|-------|-----|----------|
| 1 | Add compliance types with `framework_version` | pf-types | 80 | SEC-COMP-1 |
| 2 | Create CWE→compliance mapping tables | pf-cwe | 400 | SEC-COMP-3 |
| 3 | Add `ComplianceEnricher` to pipeline | pf-workflow | 80 | — |
| 4 | Extend Defender payload with compliance refs | pf-shift-left | 30 | — |
| 5 | Add `--compliance-report` and `--framework` flags | pf-cli | 50 | SEC-COMP-2 |
| 6 | Unit tests (≥70% coverage) | All | 100 | — |

#### Feature #220: Attack Path Graph

| # | Task | Crate | LOC | Security |
|---|------|-------|-----|----------|
| 1 | Add graph types + `GraphError` | pf-types | 250 | SEC-GRAPH-4 |
| 2 | Implement `to_mermaid()` + `to_dot()` with escaping | pf-types | — | SEC-GRAPH-2 |
| 3 | Implement `compute_critical_paths` with limits | pf-types | — | SEC-GRAPH-1 |
| 4 | Build `graph_builder` with node/edge caps | pf-composer | 200 | SEC-GRAPH-3 |
| 5 | Build `scoring` module | pf-composer | 150 | SEC-GRAPH-4 |
| 6 | Add `pf graph` CLI commands | pf-cli | 200 | — |
| 7 | Unit tests (≥70% coverage) | All | 150 | Cycle/DoS tests |

#### Feature #219: SARIF Dashboard

| # | Task | Crate | LOC | Security |
|---|------|-------|-----|----------|
| 1 | Implement `DashboardStore` with parameterized SQL | pf-cli | 200 | SEC-DASH-2, SEC-DASH-4, SEC-DASH-7 |
| 2 | Implement REST API with security headers | pf-cli | 250 | SEC-DASH-5, SEC-DASH-6 |
| 3 | Implement `dashboard serve` with localhost-only bind | pf-cli | 150 | SEC-DASH-1 |
| 4 | Embed static assets via `rust-embed` | pf-cli | 400 | SEC-DASH-3, CSP |
| 5 | SARIF import path validation | pf-cli | — | SEC-04 |
| 6 | Unit + integration tests | All | 200 | SQL injection, XSS tests |

#### Feature #222: Multi-Cloud Support

| # | Task | Crate | LOC | Security |
|---|------|-------|-----|----------|
| D1.1 | Add `CloudProvider`, `AwsResourceType`, `GcpResourceType` | pf-types | 200 | SEC-CLOUD-3 |
| D1.2 | Add `ResourceCategory` cross-cloud mapping | pf-types | — | — |
| D2.1 | Expand AWS terrain rules (50 CWEs) | pf-terrain | 400 | — |
| D2.2 | Add AWS Terraform generator | pf-terraform | 300 | SEC-CLOUD-6 |
| D2.3 | Add AWS CWE mappings | pf-cwe | 200 | — |
| D3.1 | Add GCP terrain rules | pf-terrain | 300 | — |
| D3.2 | Add GCP Terraform generator | pf-terraform | 300 | SEC-CLOUD-6 |
| D3.3 | Add GCP CWE mappings | pf-cwe | 200 | — |
| D4 | Implement `TerrainRegistry` + `MultiCloudGenerator` | pf-terrain, pf-terraform | 200 | — |
| D5 | Add `--provider` flag + auth validation | pf-cli | 100 | SEC-CLOUD-5 |
| D6 | Terraform state protection | pf-deployer | 100 | SEC-CLOUD-1, SEC-CLOUD-4 |
| D7 | Unit tests (≥70% coverage) | All | 200 | HCL injection tests |

---

## 6. Dependency Budget

### 6.1 New External Dependencies

| Dependency | Version | Crate | Purpose |
|------------|---------|-------|---------|
| `rust-embed` | 8.x | pf-cli | Embed dashboard static files |

**No other new dependencies.** All features use existing workspace deps: serde, thiserror, rusqlite, axum, tokio, futures.

### 6.2 Internal Dependency Changes

None. All features extend modules within existing crate boundaries. The dependency chain is preserved:

```
pf-types → pf-cwe → pf-terrain → pf-terraform → pf-catalog
                                                      ↓
pf-composer → pf-deployer → pf-validator → pf-eval → pf-cli
      ↓
pf-workflow → pf-investigate → pf-shift-left
```

---

## 7. Backward Compatibility Guarantees

1. **Serialization**: All new fields use `#[serde(default)]` — old JSON deserializes without error
2. **`AzureResourceType`**: Unchanged; `CloudResourceType::Azure(AzureResourceType)` wraps it
3. **`Resource.resource_type`**: Remains `AzureResourceType`; new `cloud_resource_type` is additive
4. **`Weakness.mitre_techniques`**: Retained alongside `attack_techniques`
5. **`MergedFinding`**: New fields are `skip_serializing_if` — old consumers see identical JSON
6. **Existing tests**: Zero modifications to existing test expectations

---

## 8. Testing Strategy

### 8.1 Coverage Requirements

- ≥70% coverage per new module
- All safety invariants from architecture doc tested
- All security test scenarios from security doc implemented

### 8.2 Security Test Minimums

| Category | Min Tests | Features |
|----------|-----------|----------|
| Input validation | 15 | All |
| SQL injection resistance | 5 | #219 |
| XSS prevention | 5 | #219 |
| Bind address enforcement | 3 | #219 |
| Graph cycle/DoS resistance | 5 | #220 |
| Credential redaction | 5 | #222 |
| HCL injection prevention | 5 | #222 |
| Serialization roundtrip | 10 | All |

### 8.3 Integration Test Scenarios

```gherkin
Scenario: ATT&CK enrichment for known CWE
  Given a merged finding with cwe_id "CWE-798"
  When enrichment pipeline runs
  Then attack_techniques contains "T1552.001" and "T1078.004"

Scenario: Compliance enrichment for known CWE
  Given a merged finding with cwe_id "CWE-798"
  When enrichment pipeline runs
  Then compliance.controls contains NIST 800-53 "IA-5" with framework_version "rev5"

Scenario: Graph from 3-step killchain
  Given a killchain with steps [Recon, InitialAccess, PrivEsc]
  When build_attack_graph is called
  Then result is Ok with 3 nodes, 2 edges, scores in [0.0, 10.0]

Scenario: Graph rejects oversized input
  Given a killchain producing >1000 nodes
  When build_attack_graph is called
  Then result is Err(GraphError::TooManyNodes)

Scenario: Dashboard binds to localhost only
  Given a dashboard serve command with --bind 0.0.0.0:8080
  When validation runs
  Then command fails with "must bind to localhost only"

Scenario: Azure tests unaffected by multi-cloud
  Given the full test suite
  When cargo test --workspace runs after multi-cloud changes
  Then all previously-passing tests still pass
```

---

## 9. Existing Security Debt

Address these alongside v2 features:

| Issue | Location | Severity | Fix With |
|-------|----------|----------|----------|
| Terraform output not redacted | `pf-deployer/src/terraform_cli.rs:66-97` | High | #222 (D6) |
| Bearer token no TTL | `pf-shift-left/src/auth.rs:1-94` | Medium | Separate PR |
| No scan input size limit | `pf-investigate/src/scanner.rs` | Medium | SEC-04 |
| Evidence strings unbounded | `pf-workflow/src/merge.rs:143-176` | Low | SEC-04 |

---

## 10. Resolved Open Questions

| # | Question | Resolution |
|---|----------|------------|
| 1 | ATT&CK data source: hand-curated vs STIX? | **Hand-curated** for 249 core CWEs. STIX import is follow-up work. |
| 2 | Dashboard framework: vanilla JS vs htmx? | **Vanilla JS + Pico CSS + Chart.js** (all embedded). No htmx. |
| 3 | Compliance data licensing for CIS? | **Map to control IDs and generic titles only** (public domain). No CIS description text. |
| 4 | Multi-cloud resource detection: enum vs string? | **Enum-based `CloudResourceType`** (type-safe, fail-closed on unknown variants). |
| 5 | Dashboard auth on localhost? | **Optional `--token` flag** for shared-machine environments. Not required by default. |
| 6 | Terraform state encryption? | **Out of scope for v2.** Document as future enhancement. |

---

## 11. LOC Summary

| Feature | Issue | New Files | Extended Files | LOC |
|---------|-------|-----------|----------------|-----|
| ATT&CK mapping | #218 | 1 | 5 | ~800 |
| Compliance mapping | #221 | 2 | 4 | ~1,000 |
| Attack path graph | #220 | 4 | 0 | ~1,200 |
| SARIF dashboard | #219 | 4 | 0 | ~1,500 |
| Multi-cloud | #222 | 5 | 7 | ~3,000 |
| **Total** | | **16 new** | **9 extended** | **~7,500** |

---

## 12. Document Status

| Document | Status |
|----------|--------|
| [Architecture Design](competitive-features-v2.md) | ✅ Approved — conflicts resolved in §2 |
| [API Design](api-design-v2.md) | ✅ Approved — conflicts resolved in §2 |
| [Security Requirements](security-requirements-v2.md) | ✅ Approved — controls integrated in §4 |
| **This Consolidation** | ✅ Canonical reference for implementation |
