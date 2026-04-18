# Architecture Design: Competitive Features for Powderfinger v2

**Issue**: #223 — Roadmap: competitive features for Powderfinger v2
**Tracking**: #218, #219, #220, #221, #222
**Date**: 2026-04-18
**Status**: Design specification — ready for implementation

---

## 1. Executive Summary

This design covers the top-5 ICE-scored competitive features for Powderfinger v2:

| # | Feature | ICE | Issue | New Crate | LOC Est. |
|---|---------|-----|-------|-----------|----------|
| 1 | MITRE ATT&CK mapping | 504 | #218 | — | ~800 |
| 2 | Attack path graph visualization | 486 | #220 | — | ~1200 |
| 3 | Interactive SARIF dashboard | 441 | #219 | — | ~1500 |
| 4 | Compliance framework mapping | 432 | #221 | — | ~1000 |
| 5 | Multi-cloud support (AWS/GCP) | 360 | #222 | — | ~3000+ |

**Architectural principle**: No new crates. All features extend existing crates following the established dependency chain. This keeps the workspace manageable and leverages existing module boundaries.

**Dependency order preserved**:
```
pf-types → pf-cwe → pf-terrain → pf-terraform → pf-catalog
                                                      ↓
pf-composer → pf-deployer → pf-validator → pf-eval → pf-cli
      ↓
pf-workflow → pf-investigate → pf-shift-left
```

---

## 2. Feature #218: MITRE ATT&CK Technique Mapping (ICE 504)

### 2.1 Problem Statement

Powderfinger maps findings to CWE IDs only. SOC teams and threat-informed defense workflows require ATT&CK technique IDs (e.g., T1078, T1190) for integration with SIEM/SOAR platforms, threat intelligence feeds, and the ATT&CK Navigator.

### 2.2 Current State Analysis

**Already present**:
- `Weakness.mitre_techniques: Vec<String>` — field exists but sparsely populated
- `CweEntry.mitre_techniques: Vec<String>` — field exists in pf-cwe, populated for 249 core entries
- `KillchainPhase` enum — already maps to ATT&CK tactic names (InitialAccess, Execution, etc.)

**Gap**: No systematic CWE→ATT&CK enrichment pipeline. No ATT&CK data in merged findings or SARIF output.

### 2.3 Components Involved

| Crate | Module | Change Type |
|-------|--------|-------------|
| pf-cwe | `attack_mapping.rs` (new) | CWE→ATT&CK lookup table |
| pf-cwe | `hierarchy.rs` | Enrichment pipeline extension |
| pf-types | `weakness.rs` | Add `AttackTechnique` struct |
| pf-workflow | `merge.rs` | ATT&CK enrichment during merge |
| pf-shift-left | `defender.rs` | ATT&CK refs in assessment payload |
| pf-composer | `composer.rs` | ATT&CK metadata on killchain steps |

### 2.4 Module Specifications

#### 2.4.1 `pf-types::weakness` — AttackTechnique Type

```rust
/// MITRE ATT&CK technique reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AttackTechnique {
    /// Technique ID, e.g., "T1078" or "T1078.004" (sub-technique).
    pub id: String,
    /// Human-readable name, e.g., "Valid Accounts: Cloud Accounts".
    pub name: String,
    /// ATT&CK tactic, e.g., "initial-access", "privilege-escalation".
    /// A technique may map to multiple tactics.
    pub tactics: Vec<String>,
    /// ATT&CK data source, e.g., "Cloud Service: Cloud Service Enumeration".
    pub data_sources: Vec<String>,
}
```

**Extend `Weakness`**:
```rust
pub struct Weakness {
    // ... existing fields ...
    /// Structured ATT&CK technique references (replaces raw mitre_techniques strings).
    pub attack_techniques: Vec<AttackTechnique>,
}
```

**Migration**: `mitre_techniques: Vec<String>` is kept for backward compatibility. `attack_techniques` is the canonical source. A `Weakness::all_technique_ids()` method returns the union of both.

#### 2.4.2 `pf-cwe::attack_mapping` — CWE→ATT&CK Lookup

```rust
/// Returns ATT&CK technique IDs for a CWE.
/// Source: MITRE CWE↔CAPEC↔ATT&CK cross-references.
pub fn techniques_for_cwe(cwe_id: &str) -> Vec<AttackTechnique> { ... }

/// Bulk lookup: enriches a CweEntry with structured ATT&CK data.
pub fn enrich_with_attack(entry: &mut CweEntry) { ... }

/// Static mapping data: ~250 CWE→ATT&CK pairs covering all 249 core entries.
fn attack_map() -> &'static HashMap<&'static str, Vec<(&'static str, &'static str, &'static [&'static str])>> { ... }
```

**Data model**: The mapping is derived from MITRE's published CWE→CAPEC→ATT&CK chain. For the 249 core CWEs, we embed approximately 400 technique mappings.

#### 2.4.3 `pf-workflow::merge` — ATT&CK Enrichment

```rust
/// Post-merge enrichment: adds ATT&CK techniques to merged findings.
/// Called after consensus scoring, before report generation.
///
/// Invariant: ∀ f ∈ merged_findings:
///   f.cwe_id ∈ attack_map ⟹ f.attack_techniques ≠ []
pub fn enrich_attack_techniques(findings: &mut [MergedFinding]) { ... }
```

#### 2.4.4 `pf-shift-left::defender` — SARIF ATT&CK References

Extend `AssessmentProperties.additionalData` to include:
```json
{
  "cwe_id": "CWE-798",
  "attack_techniques": ["T1078.004", "T1552.001"],
  "attack_tactics": ["initial-access", "credential-access"]
}
```

### 2.5 Safety Invariants

```
INV-ATTACK-1: ∀ finding ∈ output:
  finding.cwe_id ∈ embedded_catalog ∧ attack_map(finding.cwe_id) ≠ ∅
  ⟹ finding.attack_techniques ≠ []

INV-ATTACK-2: ∀ technique ∈ finding.attack_techniques:
  technique.id matches /^T\d{4}(\.\d{3})?$/

INV-ATTACK-3: backward_compat(finding):
  finding.mitre_techniques = finding.attack_techniques.map(|t| t.id)
```

### 2.6 Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| ATT&CK mapping incomplete for cloud CWEs | Medium | Medium | Start with MITRE-published CAPEC→ATT&CK; manually curate cloud-specific gaps |
| Struct size increase from AttackTechnique | Low | Low | Vec is empty by default; serde skip_serializing_if |
| Breaking change to Weakness serialization | Medium | High | Keep mitre_techniques field; add attack_techniques alongside |

---

## 3. Feature #220: Attack Path Graph Visualization (ICE 486)

### 3.1 Problem Statement

Powderfinger's `pf-composer` produces killchains as ordered step lists with `StepConnection` edges, but the output is flat JSON/text. Security teams need visual attack path graphs showing how an attacker chains weaknesses to reach critical assets, with exploitability scores per edge.

### 3.2 Current State Analysis

**Already present**:
- `Killchain` with `steps: Vec<KillchainStep>` and `connections: Vec<StepConnection>`
- `StepConnection` has `from_step`, `to_step`, `data_flow`, `alternatives`
- `ResourcePlan` has `relations: Vec<ResourceRelation>` (resource-level graph)
- 31 pre-built killchain templates in `pf-composer::killchain_library`

**Gap**: No graph data structure, no exploitability scoring, no visual rendering (Mermaid/DOT/HTML).

### 3.3 Components Involved

| Crate | Module | Change Type |
|-------|--------|-------------|
| pf-types | `attack_graph.rs` (new) | Graph data structure + exploitability score |
| pf-composer | `graph_builder.rs` (new) | Killchain → AttackGraph conversion |
| pf-composer | `scoring.rs` (new) | Edge exploitability scoring |
| pf-cli | `graph_cmd.rs` (new) | Mermaid/DOT/HTML rendering commands |
| pf-eval | (existing) | Graph quality metrics |

### 3.4 Module Specifications

#### 3.4.1 `pf-types::attack_graph` — Graph Data Structure

```rust
/// A node in the attack path graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackNode {
    pub id: String,
    pub label: String,
    pub node_type: AttackNodeType,
    pub cwe_id: Option<String>,
    pub severity: Option<Severity>,
    pub resource_id: Option<String>,
    pub properties: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackNodeType {
    Weakness,
    Resource,
    EntryPoint,
    CrownJewel,
    Pivot,
}

/// A directed edge representing an exploitation step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub technique: Option<String>,
    pub exploitability: ExploitabilityScore,
}

/// Composite exploitability score per CVSS-like factors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExploitabilityScore {
    /// 0.0–10.0: How easy to exploit this edge.
    pub score: f64,
    pub attack_complexity: AttackComplexity,
    pub prerequisites_met: bool,
    pub network_exposed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackComplexity { Low, High }

/// The full attack path graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackGraph {
    pub id: String,
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    pub critical_paths: Vec<AttackPath>,
}

/// A single path through the graph from entry to target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackPath {
    pub path_id: String,
    pub node_ids: Vec<String>,
    /// Composite path score = min(edge exploitability scores).
    pub composite_score: f64,
    pub blast_radius: usize,
}

impl AttackGraph {
    pub fn new(name: impl Into<String>) -> Self;
    pub fn add_node(&mut self, node: AttackNode);
    pub fn add_edge(&mut self, edge: AttackEdge);
    pub fn compute_critical_paths(&mut self);
    pub fn to_mermaid(&self) -> String;
    pub fn to_dot(&self) -> String;
}
```

#### 3.4.2 `pf-composer::graph_builder` — Killchain→Graph Conversion

```rust
/// Convert a composed Killchain into an AttackGraph.
///
/// Mapping:
///   KillchainStep → AttackNode (type=Weakness)
///   StepConnection → AttackEdge
///   ResourcePlan.resources → AttackNode (type=Resource)
///   ResourcePlan.relations → AttackEdge (resource-level)
///
/// First step with phase=InitialAccess/Reconnaissance → EntryPoint.
/// Steps with phase=Impact/Exfiltration → CrownJewel neighbor.
pub fn build_attack_graph(killchain: &Killchain) -> AttackGraph { ... }
```

#### 3.4.3 `pf-composer::scoring` — Exploitability Scoring

```rust
/// Score an edge based on the target weakness characteristics.
///
/// Factors:
///   1. CWE severity (Critical=9, High=7, Medium=4, Low=2)
///   2. Attack complexity (network-exposed → Low complexity → +2)
///   3. Prerequisites met (prior step outputs match this step inputs → +1)
///   4. Authentication required (CWE in auth-bypass family → Low → +1)
///
/// Score formula:
///   base = severity_score(target.severity)
///   if network_exposed: base += 2.0
///   if prerequisites_met: base += 1.0
///   if auth_bypass_family(target.cwe_id): base += 1.0
///   score = clamp(base, 0.0, 10.0)
pub fn score_edge(
    from: &KillchainStep,
    to: &KillchainStep,
    connection: &StepConnection,
) -> ExploitabilityScore { ... }
```

#### 3.4.4 `pf-cli::graph_cmd` — Rendering Commands

```
pf graph render --input killchain.json --format mermaid --output graph.md
pf graph render --input killchain.json --format dot --output graph.dot
pf graph render --input killchain.json --format html --output graph.html
pf graph paths --input killchain.json --top 5
```

### 3.5 Safety Invariants

```
INV-GRAPH-1: ∀ edge ∈ graph.edges:
  edge.from ∈ graph.nodes.map(|n| n.id) ∧
  edge.to ∈ graph.nodes.map(|n| n.id)

INV-GRAPH-2: ∀ path ∈ graph.critical_paths:
  path.node_ids.len() ≥ 2 ∧
  path.node_ids[0] ∈ entry_points ∧
  path.node_ids.last() ∈ crown_jewels_or_neighbors

INV-GRAPH-3: ∀ edge ∈ graph.edges:
  0.0 ≤ edge.exploitability.score ≤ 10.0

INV-GRAPH-4: ∀ path ∈ graph.critical_paths:
  path.composite_score = min(edges_in_path.map(|e| e.exploitability.score))

INV-GRAPH-5: graph.nodes.map(|n| n.id).is_unique()
```

### 3.6 Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Cyclic graphs from recursive killchain connections | Medium | High | `compute_critical_paths` uses visited-set DFS; `validate_ordering()` already detects cycles |
| NaN in exploitability scores | Low | Medium | Use `partial_cmp().unwrap_or(Equal)` per NaN-handling convention (merge.rs precedent) |
| Large graphs from complex killchains | Low | Low | Cap `critical_paths` to top-N (default 10) |

---

## 4. Feature #219: Interactive SARIF Dashboard (ICE 441)

### 4.1 Problem Statement

Powderfinger produces SARIF output and PR comments but has no standalone visualization. Security teams want drill-down from summary to finding detail, filtering by severity/CWE/resource, and trend tracking across scans.

### 4.2 Current State Analysis

**Already present**:
- `pf-shift-left` generates Defender assessment payloads (SARIF-like)
- `pf-investigate::report_formats_html` — basic HTML report (table-based)
- `pf-catalog` has SQLite storage patterns (content-addressed)
- `pf-cli` has a `serve` subcommand (for Event Grid webhook via pf-shift-left)

**Gap**: No local dashboard server, no SARIF parser, no trend storage, no drill-down UI.

### 4.3 Components Involved

| Crate | Module | Change Type |
|-------|--------|-------------|
| pf-cli | `dashboard_cmd.rs` (new) | Dashboard serve subcommand |
| pf-cli | `dashboard_api.rs` (new) | REST API handlers |
| pf-cli | `dashboard_store.rs` (new) | SQLite trend storage |
| pf-investigate | `report_formats.rs` | SARIF output improvements |
| pf-catalog | (existing) | Trend storage schema |

### 4.4 Module Specifications

#### 4.4.1 `pf-cli::dashboard_cmd` — Dashboard Server

```rust
/// Serve a local SARIF dashboard on localhost.
///
/// Usage:
///   pf dashboard serve --port 8080 --data ./results/
///   pf dashboard import --sarif findings.sarif --run-id scan-2026-04-18
///   pf dashboard trends --last 10
pub struct DashboardCmd {
    pub port: u16,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
}
```

#### 4.4.2 `pf-cli::dashboard_api` — REST API

```
GET  /api/findings           — List findings with filters
GET  /api/findings/:id       — Finding detail with evidence, remediation
GET  /api/summary            — Severity breakdown, top CWEs, top resources
GET  /api/trends             — Historical severity counts per scan run
GET  /api/runs               — List scan runs with timestamps
POST /api/runs/import        — Import SARIF file as a new run
GET  /api/export/:format     — Export current view as PDF or HTML
```

#### 4.4.3 `pf-cli::dashboard_store` — SQLite Schema

```sql
CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT,
    findings_count INTEGER,
    critical_count INTEGER,
    high_count INTEGER,
    medium_count INTEGER,
    low_count INTEGER
);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id),
    cwe_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    resource_id TEXT,
    resource_type TEXT,
    evidence TEXT,
    remediation TEXT,
    attack_techniques TEXT,
    compliance_controls TEXT,
    status TEXT DEFAULT 'open'
);

CREATE INDEX idx_findings_run ON findings(run_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_cwe ON findings(cwe_id);
```

#### 4.4.4 Dashboard UI Architecture

**Static HTML/JS/CSS served from embedded assets** (no build toolchain dependency):
- Single-page app with vanilla JS + Pico CSS
- Embedded in binary via `rust-embed` crate
- Charts via Chart.js (CDN or embedded)

**UI Views**:
1. **Summary**: Donut chart by severity, top-10 CWEs, resource heatmap
2. **Findings table**: Sortable/filterable, click to expand
3. **Finding detail**: Evidence, resource, remediation, ATT&CK, compliance
4. **Trends**: Line chart over scan runs
5. **Export**: HTML report download

### 4.5 Safety Invariants

```
INV-DASH-1: ∀ request ∈ api_requests:
  request.bind_addr = "127.0.0.1"
  // Dashboard binds to localhost only.

INV-DASH-2: ∀ sarif_import:
  imported_findings.count = sarif.runs[0].results.count
  // No silent data loss during import.

INV-DASH-3: dashboard_db.runs.is_append_only
  // Historical data is never mutated.
```

### 4.6 Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| JS framework bloat | Medium | Medium | Vanilla JS + CDN chart library; no build step |
| SQLite contention | Low | Low | Single-writer; local tool |
| Binary size from embedded assets | Low | Low | gzip compress; <200KB total |

---

## 5. Feature #221: Compliance Framework Mapping (ICE 432)

### 5.1 Problem Statement

Enterprise customers need audit-ready reports mapping findings to compliance controls (CIS Benchmarks, NIST 800-53, SOC 2, PCI-DSS). Powderfinger maps to CWE only.

### 5.2 Current State Analysis

**Already present**:
- `CweEntry.category` for security domains (13 categories)
- `pf-cwe::hierarchy` enrichment pipeline pattern
- Finding merge in `pf-workflow` does CWE-family grouping

**Gap**: No compliance control data, no CWE→control mapping, no compliance reporting.

### 5.3 Components Involved

| Crate | Module | Change Type |
|-------|--------|-------------|
| pf-types | `compliance.rs` (new) | ComplianceMapping type |
| pf-cwe | `compliance_data.rs` (new) | CWE→control mapping tables |
| pf-cwe | `hierarchy.rs` | Add compliance enrichment step |
| pf-workflow | `merge.rs` | Compliance enrichment during merge |
| pf-shift-left | `defender.rs` | Compliance refs in SARIF |
| pf-cli | `investigate_cmd.rs` | --compliance-report and --framework flags |

### 5.4 Module Specifications

#### 5.4.1 `pf-types::compliance` — Compliance Types

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceFramework {
    CisAzure, CisAws, CisGcp,
    Nist80053, Soc2, PciDss, Iso27001, Hipaa,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    pub family: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceMapping {
    pub controls: Vec<ComplianceControl>,
}

impl ComplianceMapping {
    pub fn by_framework(&self, fw: &ComplianceFramework) -> Vec<&ComplianceControl>;
    pub fn framework_names(&self) -> Vec<&ComplianceFramework>;
    pub fn is_empty(&self) -> bool;
}
```

#### 5.4.2 `pf-cwe::compliance_data` — Mapping Tables

```rust
/// Returns compliance controls mapped to a CWE.
pub fn controls_for_cwe(cwe_id: &str) -> Vec<ComplianceControl> { ... }

/// Static mapping data per framework.
fn cis_azure_map() -> &'static HashMap<&'static str, Vec<(&'static str, &'static str)>> { ... }
fn nist_800_53_map() -> &'static HashMap<&'static str, Vec<(&'static str, &'static str, &'static str)>> { ... }
fn soc2_map() -> &'static HashMap<&'static str, Vec<(&'static str, &'static str)>> { ... }
fn pci_dss_map() -> &'static HashMap<&'static str, Vec<(&'static str, &'static str)>> { ... }
```

#### 5.4.3 CLI Integration

```
pf investigate run --compliance-report --framework nist-800-53
pf investigate run --compliance-report --framework all
```

### 5.5 Safety Invariants

```
INV-COMP-1: ∀ framework ∈ ComplianceFramework:
  all_controls(framework).len() > 0

INV-COMP-2: ∀ control ∈ finding.compliance.controls:
  control.control_id.len() > 0

INV-COMP-3: controls_for_cwe("CWE-NONEXISTENT") = []
```

### 5.6 Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Compliance data size | Medium | Low | Static HashMap; ~50KB string data |
| Framework version drift | High | Medium | Version field on ComplianceFramework |
| Incomplete coverage | Medium | Medium | Start with Top 25 CWEs fully; track % in tests |

---

## 6. Feature #222: Multi-Cloud Support — AWS and GCP (ICE 360)

### 6.1 Problem Statement

Powderfinger is Azure-only for deployment. Enterprise customers require multi-cloud. Every major competitor supports AWS, Azure, and GCP.

### 6.2 Current State Analysis

**Already present**:
- `pf-terrain/src/aws/` with pilot rules
- `pf-terraform` has `aws_generator.rs` (pilot)
- Terraform provider abstraction via `providers_tf`

**Gap**: No cloud-agnostic resource abstraction. Minimal AWS. No GCP.

### 6.3 Phased Implementation

- Phase 1: Cloud-agnostic resource abstraction (~800 LOC)
- Phase 2: AWS weakness deployment (~1200 LOC)
- Phase 3: GCP support (~1000 LOC)

### 6.4 Module Specifications

#### 6.4.1 `pf-types::resource` — Cloud-Agnostic Abstraction

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider { Azure, Aws, Gcp }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "provider", content = "resource_type")]
pub enum CloudResourceType {
    Azure(AzureResourceType),
    Aws(AwsResourceType),
    Gcp(GcpResourceType),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AwsResourceType {
    S3Bucket, Ec2Instance, IamRole, IamPolicy, IamUser,
    RdsInstance, LambdaFunction, DynamoDbTable, SqsQueue,
    SecurityGroup, Vpc, CloudTrail, KmsKey,
    SecretsManagerSecret, EksCluster, EcrRepository,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GcpResourceType {
    ComputeInstance, GcsBucket, IamServiceAccount, IamBinding,
    CloudSqlInstance, CloudFunction, GkeCluster, PubsubTopic,
    BigqueryDataset, KmsKeyRing, SecretManagerSecret,
    VpcNetwork, FirewallRule,
}

/// Cloud-agnostic resource categories for cross-cloud correlation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCategory {
    ObjectStorage, Compute, Identity, Database, Serverless,
    Networking, Secrets, Container, Messaging, Monitoring, Encryption,
}

impl CloudResourceType {
    pub fn provider(&self) -> CloudProvider;
    pub fn category(&self) -> ResourceCategory;
}
```

**Migration strategy**: `AzureResourceType` remains untouched. `CloudResourceType::Azure(AzureResourceType)` wraps it. Existing code unaffected.

#### 6.4.2 `pf-terrain::aws` — Expanded AWS Rules (Phase 2)

```rust
pub struct AwsTerrainPlanner;
impl AwsTerrainPlanner {
    pub fn plan_for_cwe(cwe_id: &str) -> Option<ResourcePlan>;
    pub fn supported_cwes() -> Vec<&'static str>;
}
```

50 CWE→AWS mappings covering: S3, IAM, RDS, Lambda, KMS, Secrets Manager.

#### 6.4.3 `pf-terrain::gcp` — GCP Rules (Phase 3)

```rust
pub struct GcpTerrainPlanner;
impl GcpTerrainPlanner {
    pub fn plan_for_cwe(cwe_id: &str) -> Option<ResourcePlan>;
    pub fn supported_cwes() -> Vec<&'static str>;
}
```

#### 6.4.4 `pf-terraform` — Multi-Provider Generation

```rust
pub struct MultiCloudGenerator {
    azure: TerraformGenerator,
    aws: AwsTerraformGenerator,
    gcp: GcpTerraformGenerator,
}
impl MultiCloudGenerator {
    pub fn generate(&self, plan: &ResourcePlan, provider: CloudProvider) -> TerraformTemplate;
}
```

### 6.5 Safety Invariants

```
INV-CLOUD-1: ∀ resource ∈ resource_plan:
  resource.cloud_resource_type.provider() = plan.target_provider

INV-CLOUD-2: ∀ cwe ∈ supported_cwes(Azure):
  terrain_planner.plan_for_cwe(cwe, Azure).is_some()
  // No Azure regression.

INV-CLOUD-3: ∀ existing_test ∈ test_suite: existing_test.passes()

INV-CLOUD-4: ∀ provider ∈ {Azure, Aws, Gcp}:
  CloudResourceType::{provider}(resource).category() ∈ ResourceCategory

INV-CLOUD-5: ∀ (r1, r2) ∈ cross_cloud_edges:
  r1.provider() ≠ r2.provider() ⟹ r1.category() = r2.category()
```

### 6.6 Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| AzureResourceType deeply embedded | High | High | Wrapper approach avoids refactoring |
| AWS/GCP template coverage gaps | High | Medium | Start with 20 resource types per cloud |
| Scanner rule explosion (3×) | Medium | Medium | Provider-agnostic pattern matching |

---

## 7. Cross-Cutting Concerns

### 7.1 Feature Interaction Matrix

```
                 #218      #220      #219       #221        #222
                ATT&CK    Graph    Dashboard  Compliance  Multi-cloud
pf-types          ✎         ✎                    ✎           ✎
pf-cwe            ✎                              ✎           ✎
pf-workflow       ✎                              ✎           ✎
pf-composer                 ✎                                ✎
pf-shift-left     ✎                              ✎
pf-cli                      ✎         ✎          ✎
pf-investigate                                               ✎
pf-terrain                                                   ✎
pf-terraform                                                 ✎
pf-deployer                                                  ✎
pf-catalog                             ✎
```

### 7.2 Recommended Implementation Order

```
Phase A (parallel):
  ├─ #218 ATT&CK mapping     ← pf-types + pf-cwe + pf-workflow
  └─ #221 Compliance mapping  ← pf-types + pf-cwe + pf-workflow

Phase B (after A):
  └─ #220 Attack path graph   ← pf-types + pf-composer + pf-cli

Phase C (after A):
  └─ #219 SARIF dashboard     ← pf-cli + pf-catalog

Phase D (independent, long-running):
  └─ #222 Multi-cloud
      ├─ D1: Cloud-agnostic types (pf-types)
      ├─ D2: AWS terrain + terraform
      └─ D3: GCP support
```

### 7.3 Shared Enrichment Pipeline

Features #218 and #221 share an identical pattern. Generalize:

```rust
/// Generic post-merge enrichment trait.
pub trait FindingEnricher: Send + Sync {
    fn name(&self) -> &str;
    fn enrich(&self, finding: &mut MergedFinding);
}

/// Chain of enrichers applied sequentially.
pub struct EnrichmentPipeline {
    enrichers: Vec<Box<dyn FindingEnricher>>,
}

impl EnrichmentPipeline {
    pub fn new() -> Self;
    pub fn add(&mut self, enricher: impl FindingEnricher + 'static);
    /// Invariant: enrichers applied in registration order.
    /// Invariant: each enricher is infallible (logs warnings, never panics).
    pub fn run(&self, findings: &mut [MergedFinding]);
}
```

### 7.4 MergedFinding Extensions

```rust
pub struct MergedFinding {
    // ... existing fields ...
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,
    #[serde(default, skip_serializing_if = "ComplianceMapping::is_empty")]
    pub compliance: ComplianceMapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<CloudProvider>,
}
```

### 7.5 Testing Strategy

- **Unit tests** per module: data mapping, scoring, serialization roundtrip
- **Integration tests** per crate: enrichment pipeline, graph construction, API
- **Coverage**: ≥70% per new module

**Gherkin scenarios for complex behaviors**:

```gherkin
Scenario: ATT&CK enrichment for known CWE
  Given a merged finding with cwe_id "CWE-798"
  When ATT&CK enrichment is applied
  Then attack_techniques contains "T1552.001" and "T1078.004"

Scenario: Graph from 3-step killchain
  Given a killchain with steps [Recon, InitialAccess, PrivEsc]
  When build_attack_graph is called
  Then graph has 3 nodes, 2 edges, exploitability scores in [0, 10]

Scenario: Azure tests unaffected by multi-cloud
  Given the full test suite
  When cargo test --workspace runs after multi-cloud changes
  Then all previously-passing tests still pass
```

---

## 8. Dependency Changes

### 8.1 New External Dependencies

| Dependency | Version | Used By | Purpose |
|------------|---------|---------|---------|
| `rust-embed` | 8.x | pf-cli | Embed dashboard HTML/JS/CSS |

No other new dependencies. All features use existing: serde, axum, rusqlite, tokio.

### 8.2 Internal Dependency Changes

None. All features extend modules within current crate boundaries.

---

## 9. Summary of New Files

| Feature | Crate | New File | LOC Est. |
|---------|-------|----------|----------|
| #218 | pf-types | `weakness.rs` (extend) | 40 |
| #218 | pf-cwe | `attack_mapping.rs` | 300 |
| #218 | pf-workflow | `merge.rs` (extend) | 50 |
| #218 | pf-shift-left | `defender.rs` (extend) | 30 |
| #218 | pf-composer | `composer.rs` (extend) | 30 |
| #220 | pf-types | `attack_graph.rs` | 250 |
| #220 | pf-composer | `graph_builder.rs` | 200 |
| #220 | pf-composer | `scoring.rs` | 150 |
| #220 | pf-cli | `graph_cmd.rs` | 200 |
| #219 | pf-cli | `dashboard_cmd.rs` | 150 |
| #219 | pf-cli | `dashboard_api.rs` | 250 |
| #219 | pf-cli | `dashboard_store.rs` | 200 |
| #219 | pf-cli | `static/` (HTML/JS/CSS) | 400 |
| #221 | pf-types | `compliance.rs` | 80 |
| #221 | pf-cwe | `compliance_data.rs` | 400 |
| #221 | pf-workflow | `merge.rs` (extend) | 50 |
| #221 | pf-shift-left | `defender.rs` (extend) | 30 |
| #221 | pf-cli | `investigate_cmd.rs` (extend) | 50 |
| #222 | pf-types | `resource.rs` (extend) | 200 |
| #222 | pf-terrain | `aws/` (expand) | 400 |
| #222 | pf-terrain | `gcp/` | 300 |
| #222 | pf-terraform | `gcp_generator.rs` | 300 |
| #222 | pf-cwe | `hierarchy_data_aws.rs` | 200 |
| #222 | pf-cwe | `hierarchy_data_gcp.rs` | 200 |
| #222 | pf-investigate | `scanner.rs` (extend) | 100 |
| #222 | pf-workflow | `merge.rs` (extend) | 50 |
| **Total** | | **18 new + 9 extended** | **~4,610** |

---

## 10. Open Questions

1. **ATT&CK data source**: Hand-curated for 249 core CWEs vs. MITRE STIX JSON (15MB). Recommendation: hand-curated, STIX import as follow-up.
2. **Dashboard framework**: Vanilla JS vs. htmx. Recommendation: htmx for server-driven UI.
3. **Compliance data licensing**: CIS Benchmarks are licensed. Map to control IDs/titles only (public domain).
4. **Multi-cloud resource detection**: Explicit `cloud_provider` field on Resource (not ARN/ARM parsing).
