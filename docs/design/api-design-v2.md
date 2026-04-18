# API Design: Powderfinger v2 Competitive Features

**Parent**: [Architecture Design](competitive-features-v2.md)
**Issues**: #218, #219, #220, #221, #222
**Date**: 2026-04-18
**Status**: API specification — ready for review

---

## 1. Overview

This document specifies the public Rust APIs for the 5 competitive features. Each section defines exact type signatures, method contracts, error handling, and backward-compatibility constraints.

**Conventions**:
- All public types derive `Serialize, Deserialize, Debug, Clone`
- New `Vec<T>` fields use `#[serde(default, skip_serializing_if = "Vec::is_empty")]`
- New `Option<T>` fields use `#[serde(default, skip_serializing_if = "Option::is_none")]`
- Error types use `thiserror`
- Modules ≤ 400 lines

---

## 2. Feature #218: MITRE ATT&CK Mapping API

### 2.1 New Types — `pf-types::attack`

```rust
// pf-types/src/attack.rs (new module, ~80 LOC)

/// MITRE ATT&CK technique reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AttackTechnique {
    /// Technique ID: "T1078" or sub-technique "T1078.004".
    pub id: String,
    /// Human-readable name: "Valid Accounts: Cloud Accounts".
    pub name: String,
    /// ATT&CK tactics this technique belongs to.
    /// E.g., ["initial-access", "privilege-escalation"].
    pub tactics: Vec<String>,
    /// ATT&CK data sources for detection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_sources: Vec<String>,
}

impl AttackTechnique {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self;

    /// Validates technique ID format: T[0-9]{4}(.[0-9]{3})?
    pub fn is_valid_id(&self) -> bool;

    /// Returns the parent technique ID for a sub-technique.
    /// "T1078.004" → Some("T1078"), "T1078" → None.
    pub fn parent_technique(&self) -> Option<&str>;
}
```

### 2.2 Weakness Extension — `pf-types::weakness`

```rust
// Extend existing Weakness struct (weakness.rs)
pub struct Weakness {
    // ... all existing fields unchanged ...

    /// Structured ATT&CK technique references.
    /// Canonical source — replaces raw mitre_techniques for new code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,
}

impl Weakness {
    // Existing methods unchanged.

    /// Builder: attach ATT&CK techniques.
    pub fn with_attack_techniques(mut self, techniques: Vec<AttackTechnique>) -> Self;

    /// Returns union of attack_techniques IDs + legacy mitre_techniques.
    /// Deduplicates by ID.
    pub fn all_technique_ids(&self) -> Vec<String>;
}
```

**Backward compatibility**: `mitre_techniques: Vec<String>` is retained. Serialization includes both fields. Deserialization of old JSON (missing `attack_techniques`) produces `vec![]`.

### 2.3 CWE→ATT&CK Lookup — `pf-cwe::attack_mapping`

```rust
// pf-cwe/src/attack_mapping.rs (new module, ~300 LOC)

use pf_types::attack::AttackTechnique;

/// Returns structured ATT&CK techniques for a CWE ID.
/// Returns empty vec for unknown CWEs.
///
/// # Examples
/// ```
/// let techniques = techniques_for_cwe("CWE-798");
/// assert!(techniques.iter().any(|t| t.id == "T1552.001"));
/// ```
pub fn techniques_for_cwe(cwe_id: &str) -> Vec<AttackTechnique>;

/// Enriches a CweEntry in-place with structured ATT&CK data.
/// Populates entry.mitre_techniques from the mapping if empty.
pub fn enrich_entry_with_attack(entry: &mut CweEntry);

/// Returns all CWE IDs that have ATT&CK mappings.
pub fn mapped_cwe_ids() -> Vec<&'static str>;

/// Returns all unique ATT&CK technique IDs in the mapping.
pub fn all_technique_ids() -> Vec<&'static str>;
```

### 2.4 Enrichment Integration — `pf-workflow::merge`

```rust
// Extend MergedFinding (merge.rs)
pub struct MergedFinding {
    // ... existing fields ...

    /// ATT&CK techniques enriched post-merge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,
}

/// Enriches merged findings with ATT&CK technique data.
/// Invariant: if finding has cwe_id in attack_map, attack_techniques is non-empty.
pub fn enrich_attack_techniques(findings: &mut [MergedFinding]);
```

---

## 3. Feature #220: Attack Path Graph API

### 3.1 Graph Types — `pf-types::attack_graph`

```rust
// pf-types/src/attack_graph.rs (new module, ~250 LOC)

use crate::Severity;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackNodeType {
    Weakness,
    Resource,
    EntryPoint,
    CrownJewel,
    Pivot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackNode {
    pub id: String,
    pub label: String,
    pub node_type: AttackNodeType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub properties: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackComplexity {
    Low,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExploitabilityScore {
    /// 0.0–10.0 composite score.
    pub score: f64,
    pub attack_complexity: AttackComplexity,
    pub prerequisites_met: bool,
    pub network_exposed: bool,
}

impl ExploitabilityScore {
    /// Clamps score to [0.0, 10.0]. NaN becomes 0.0.
    pub fn new(score: f64, complexity: AttackComplexity) -> Self;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technique: Option<String>,
    pub exploitability: ExploitabilityScore,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackPath {
    pub path_id: String,
    pub node_ids: Vec<String>,
    /// min(edge exploitability scores along path).
    pub composite_score: f64,
    /// Number of distinct resources reachable from the terminal node.
    pub blast_radius: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackGraph {
    pub id: String,
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_paths: Vec<AttackPath>,
}

impl AttackGraph {
    pub fn new(name: impl Into<String>) -> Self;
    pub fn add_node(&mut self, node: AttackNode);
    pub fn add_edge(&mut self, edge: AttackEdge);

    /// DFS from entry_point nodes to crown_jewel nodes.
    /// Populates self.critical_paths, sorted by composite_score desc.
    /// max_paths caps output (default 10).
    pub fn compute_critical_paths(&mut self, max_paths: usize);

    /// Render as Mermaid flowchart syntax.
    pub fn to_mermaid(&self) -> String;

    /// Render as Graphviz DOT syntax.
    pub fn to_dot(&self) -> String;

    /// Returns node by ID.
    pub fn get_node(&self, id: &str) -> Option<&AttackNode>;

    /// Returns edges originating from a node.
    pub fn edges_from(&self, node_id: &str) -> Vec<&AttackEdge>;

    /// Validates referential integrity (all edge endpoints exist in nodes).
    pub fn validate(&self) -> Result<(), Vec<String>>;
}
```

### 3.2 Graph Builder — `pf-composer::graph_builder`

```rust
// pf-composer/src/graph_builder.rs (new module, ~200 LOC)

use pf_types::attack_graph::AttackGraph;
use pf_types::killchain::Killchain;

/// Convert a killchain into an attack graph.
///
/// Mapping:
///   KillchainStep → AttackNode(Weakness)
///   StepConnection → AttackEdge
///   ResourcePlan.resources → AttackNode(Resource)
///   First InitialAccess/Recon step → EntryPoint
///   Impact/Exfiltration steps → CrownJewel
///
/// Automatically computes critical paths after construction.
pub fn build_attack_graph(killchain: &Killchain) -> AttackGraph;

/// Build graph from multiple killchains (multi-path attack surface).
pub fn build_composite_graph(
    killchains: &[Killchain],
    name: impl Into<String>,
) -> AttackGraph;
```

### 3.3 Exploitability Scoring — `pf-composer::scoring`

```rust
// pf-composer/src/scoring.rs (new module, ~150 LOC)

use pf_types::attack_graph::ExploitabilityScore;
use pf_types::killchain::{KillchainStep, StepConnection};

/// Score a single edge between two killchain steps.
///
/// Formula:
///   base = severity_score(target.severity)  // Critical=9, High=7, Medium=4, Low=2
///   if network_exposed: base += 2.0
///   if prerequisites_met: base += 1.0
///   if auth_bypass_cwe(target.cwe_id): base += 1.0
///   score = clamp(base, 0.0, 10.0)
pub fn score_edge(
    from: &KillchainStep,
    to: &KillchainStep,
    connection: &StepConnection,
) -> ExploitabilityScore;

/// Score all edges in a killchain and return (from_id, to_id, score) tuples.
pub fn score_killchain(killchain: &Killchain) -> Vec<(String, String, ExploitabilityScore)>;
```

### 3.4 CLI Commands — `pf-cli::graph_cmd`

```
pf graph render --input <killchain.json> --format <mermaid|dot|html> [--output <file>]
pf graph paths  --input <killchain.json> [--top <N>]
pf graph validate --input <killchain.json>
```

---

## 4. Feature #219: Interactive SARIF Dashboard API

### 4.1 Dashboard Store — `pf-cli::dashboard_store`

```rust
// pf-cli/src/dashboard_store.rs (new module, ~200 LOC)

/// Persistent storage for dashboard scan runs and findings.
pub struct DashboardStore {
    conn: rusqlite::Connection,
}

impl DashboardStore {
    /// Opens or creates the SQLite database at the given path.
    /// Runs migrations on first open.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, DashboardError>;

    /// Import a SARIF JSON file as a new scan run.
    /// Returns the run_id assigned.
    pub fn import_sarif(&self, sarif_json: &str, source: &str) -> Result<String, DashboardError>;

    /// Import merged findings directly (non-SARIF path).
    pub fn import_findings(
        &self,
        findings: &[MergedFinding],
        run_id: &str,
        source: &str,
    ) -> Result<(), DashboardError>;

    /// List all scan runs, newest first.
    pub fn list_runs(&self) -> Result<Vec<ScanRun>, DashboardError>;

    /// Query findings with optional filters.
    pub fn query_findings(&self, filter: &FindingFilter) -> Result<Vec<DashboardFinding>, DashboardError>;

    /// Get a single finding by ID.
    pub fn get_finding(&self, id: &str) -> Result<Option<DashboardFinding>, DashboardError>;

    /// Summary statistics for a run (or all runs if run_id is None).
    pub fn summary(&self, run_id: Option<&str>) -> Result<DashboardSummary, DashboardError>;

    /// Trend data: severity counts per run over last N runs.
    pub fn trends(&self, last_n: usize) -> Result<Vec<TrendPoint>, DashboardError>;
}

/// Filter for querying findings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingFilter {
    pub run_id: Option<String>,
    pub severity: Option<String>,
    pub cwe_id: Option<String>,
    pub resource_type: Option<String>,
    pub status: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRun {
    pub id: String,
    pub timestamp: String,
    pub source: String,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardFinding {
    pub id: String,
    pub run_id: String,
    pub cwe_id: Option<String>,
    pub title: String,
    pub severity: String,
    pub resource_id: Option<String>,
    pub resource_type: Option<String>,
    pub evidence: Option<String>,
    pub remediation: Option<String>,
    pub attack_techniques: Vec<String>,
    pub compliance_controls: Vec<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSummary {
    pub total_findings: usize,
    pub by_severity: HashMap<String, usize>,
    pub top_cwes: Vec<(String, usize)>,
    pub top_resources: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendPoint {
    pub run_id: String,
    pub timestamp: String,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum DashboardError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("SARIF parse error: {0}")]
    SarifParse(String),
    #[error("not found: {0}")]
    NotFound(String),
}
```

### 4.2 Dashboard REST API — `pf-cli::dashboard_api`

```rust
// pf-cli/src/dashboard_api.rs (new module, ~250 LOC)
// Uses axum for HTTP routing (already a workspace dependency).

/// Build the axum Router for dashboard API.
///
/// Routes:
///   GET  /api/findings         → list findings (query params: severity, cwe_id, etc.)
///   GET  /api/findings/:id     → finding detail
///   GET  /api/summary          → severity breakdown, top CWEs
///   GET  /api/trends           → historical severity counts
///   GET  /api/runs             → list scan runs
///   POST /api/runs/import      → import SARIF file
///   GET  /api/export/:format   → export as HTML
///
/// All responses are JSON. Dashboard UI is served as static files at /.
pub fn build_router(store: Arc<DashboardStore>) -> axum::Router;
```

### 4.3 CLI Commands

```
pf dashboard serve   --port <PORT> --data <DIR> [--db <PATH>]
pf dashboard import  --sarif <FILE> --run-id <ID> [--db <PATH>]
pf dashboard trends  --last <N> [--db <PATH>]
```

---

## 5. Feature #221: Compliance Framework Mapping API

### 5.1 Compliance Types — `pf-types::compliance`

```rust
// pf-types/src/compliance.rs (new module, ~80 LOC)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceFramework {
    CisAzure,
    CisAws,
    CisGcp,
    Nist80053,
    Soc2,
    PciDss,
    Iso27001,
    Hipaa,
}

impl ComplianceFramework {
    /// Display name: "CIS Azure" / "NIST 800-53" / "SOC 2" etc.
    pub fn display_name(&self) -> &str;

    /// Parse from CLI flag: "nist-800-53" → Nist80053, "all" → None.
    pub fn from_flag(s: &str) -> Option<Self>;

    /// All supported frameworks.
    pub fn all() -> &'static [ComplianceFramework];
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    /// E.g., "AC-2", "CC6.1", "6.5.1".
    pub control_id: String,
    /// Human-readable title.
    pub title: String,
    /// Control family within the framework.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComplianceMapping {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<ComplianceControl>,
}

impl ComplianceMapping {
    pub fn new() -> Self;

    /// Filter controls by framework.
    pub fn by_framework(&self, fw: &ComplianceFramework) -> Vec<&ComplianceControl>;

    /// Unique frameworks present in this mapping.
    pub fn frameworks(&self) -> Vec<&ComplianceFramework>;

    pub fn is_empty(&self) -> bool;

    /// Merge another mapping (deduplicates by framework+control_id).
    pub fn merge(&mut self, other: &ComplianceMapping);
}
```

### 5.2 CWE→Compliance Lookup — `pf-cwe::compliance_data`

```rust
// pf-cwe/src/compliance_data.rs (new module, ~400 LOC)

use pf_types::compliance::{ComplianceControl, ComplianceFramework};

/// Returns all compliance controls mapped to a CWE.
/// Returns empty vec for unmapped CWEs.
pub fn controls_for_cwe(cwe_id: &str) -> Vec<ComplianceControl>;

/// Filter to a specific framework.
pub fn controls_for_cwe_framework(
    cwe_id: &str,
    framework: &ComplianceFramework,
) -> Vec<ComplianceControl>;

/// Returns all CWE IDs that have compliance mappings.
pub fn mapped_cwe_ids() -> Vec<&'static str>;

/// Returns coverage stats: (framework, mapped_cwe_count) pairs.
pub fn coverage_stats() -> Vec<(ComplianceFramework, usize)>;
```

### 5.3 MergedFinding Extension

```rust
// Extend MergedFinding (pf-workflow/src/merge.rs)
pub struct MergedFinding {
    // ... existing fields + attack_techniques from §2.4 ...

    /// Compliance controls mapped from CWE.
    #[serde(default, skip_serializing_if = "ComplianceMapping::is_empty")]
    pub compliance: ComplianceMapping,
}

/// Enriches merged findings with compliance control data.
pub fn enrich_compliance(findings: &mut [MergedFinding]);

/// Enriches with a specific framework only.
pub fn enrich_compliance_framework(
    findings: &mut [MergedFinding],
    framework: &ComplianceFramework,
);
```

---

## 6. Feature #222: Multi-Cloud Support API

### 6.1 Cloud Provider Abstraction — `pf-types::resource` Extension

```rust
// Extend existing resource.rs

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider {
    Azure,
    Aws,
    Gcp,
}

/// Cloud-agnostic resource type wrapper.
/// Azure variant wraps the existing AzureResourceType (no breaking change).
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

/// Cross-cloud resource categories for correlation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCategory {
    ObjectStorage, Compute, Identity, Database, Serverless,
    Networking, Secrets, Container, Messaging, Monitoring, Encryption,
}

impl CloudResourceType {
    pub fn provider(&self) -> CloudProvider;
    pub fn category(&self) -> ResourceCategory;
    pub fn display_name(&self) -> String;
}

impl std::fmt::Display for CloudProvider { ... }
impl std::fmt::Display for AwsResourceType { ... }
impl std::fmt::Display for GcpResourceType { ... }
```

**Migration**: `Resource.resource_type` remains `AzureResourceType`. A new optional field `cloud_resource_type: Option<CloudResourceType>` is added. When `cloud_resource_type` is `None`, the resource is Azure (inferred from `resource_type`).

### 6.2 Terrain Planner Trait — `pf-terrain`

```rust
// pf-terrain/src/lib.rs (extend)

/// Cloud-agnostic terrain planning trait.
pub trait TerrainPlanner: Send + Sync {
    fn provider(&self) -> CloudProvider;
    fn plan_for_cwe(&self, cwe_id: &str) -> Option<ResourcePlan>;
    fn supported_cwes(&self) -> Vec<&'static str>;
}

// Existing Azure planner implements TerrainPlanner.
// New:
pub struct AwsTerrainPlanner;
impl TerrainPlanner for AwsTerrainPlanner { ... }

pub struct GcpTerrainPlanner;
impl TerrainPlanner for GcpTerrainPlanner { ... }

/// Registry of terrain planners by provider.
pub struct TerrainRegistry {
    planners: HashMap<CloudProvider, Box<dyn TerrainPlanner>>,
}

impl TerrainRegistry {
    pub fn new() -> Self;  // Registers all three providers.
    pub fn plan(&self, cwe_id: &str, provider: &CloudProvider) -> Option<ResourcePlan>;
    pub fn plan_any(&self, cwe_id: &str) -> Vec<(CloudProvider, ResourcePlan)>;
}
```

### 6.3 Multi-Cloud Terraform Generation — `pf-terraform`

```rust
// pf-terraform/src/lib.rs (extend)

/// Multi-cloud Terraform generation.
pub struct MultiCloudGenerator {
    azure: TerraformGenerator,    // existing
    aws: AwsTerraformGenerator,   // new
    gcp: GcpTerraformGenerator,   // new
}

impl MultiCloudGenerator {
    pub fn new() -> Self;

    /// Generate Terraform for a specific provider.
    pub fn generate(
        &self,
        plan: &ResourcePlan,
        provider: &CloudProvider,
    ) -> Result<TerraformTemplate, TerraformError>;

    /// Generate for all applicable providers.
    pub fn generate_all(
        &self,
        plan: &ResourcePlan,
    ) -> Vec<(CloudProvider, Result<TerraformTemplate, TerraformError>)>;
}

#[derive(Debug, thiserror::Error)]
pub enum TerraformError {
    #[error("unsupported resource type for provider {0}: {1}")]
    UnsupportedResource(CloudProvider, String),
    #[error("generation error: {0}")]
    Generation(String),
}
```

---

## 7. Shared Enrichment Pipeline — `pf-workflow`

```rust
// pf-workflow/src/enrichment.rs (new module, ~100 LOC)

/// Generic post-merge enrichment trait.
/// Each enricher is infallible — logs warnings, never panics.
pub trait FindingEnricher: Send + Sync {
    fn name(&self) -> &str;
    fn enrich(&self, finding: &mut MergedFinding);
}

/// Chain of enrichers applied in registration order.
pub struct EnrichmentPipeline {
    enrichers: Vec<Box<dyn FindingEnricher>>,
}

impl EnrichmentPipeline {
    pub fn new() -> Self;

    /// Register an enricher. Order matters — first registered runs first.
    pub fn add(&mut self, enricher: impl FindingEnricher + 'static) -> &mut Self;

    /// Run all enrichers over findings.
    pub fn run(&self, findings: &mut [MergedFinding]);

    /// Build the default pipeline (ATT&CK + Compliance).
    pub fn default_pipeline() -> Self;
}

// Concrete enrichers:
pub struct AttackEnricher;          // implements FindingEnricher
pub struct ComplianceEnricher;      // implements FindingEnricher
pub struct CloudProviderEnricher;   // implements FindingEnricher
```

---

## 8. pf-types Module Registry Update

```rust
// pf-types/src/lib.rs — updated
pub mod attack;        // NEW: AttackTechnique
pub mod attack_graph;  // NEW: AttackGraph, AttackNode, AttackEdge, etc.
pub mod compliance;    // NEW: ComplianceFramework, ComplianceControl, etc.
pub mod error;
pub mod killchain;
pub mod resource;      // EXTENDED: CloudProvider, AwsResourceType, GcpResourceType
pub mod terraform;
pub mod validation;
pub mod weakness;      // EXTENDED: attack_techniques field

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

---

## 9. CLI Command Surface

| Command | Feature | Description |
|---------|---------|-------------|
| `pf graph render` | #220 | Render killchain as Mermaid/DOT/HTML |
| `pf graph paths` | #220 | List critical attack paths |
| `pf graph validate` | #220 | Check graph referential integrity |
| `pf dashboard serve` | #219 | Start local dashboard server |
| `pf dashboard import` | #219 | Import SARIF file into dashboard |
| `pf dashboard trends` | #219 | Show severity trends |
| `pf investigate run --compliance-report` | #221 | Include compliance mapping |
| `pf investigate run --framework <name>` | #221 | Filter to specific framework |
| `pf investigate run --provider <aws\|gcp>` | #222 | Multi-cloud investigation |
| `pf deploy --provider <aws\|gcp\|azure>` | #222 | Multi-cloud deployment |

---

## 10. Error Handling Summary

| Module | Error Type | Approach |
|--------|-----------|----------|
| pf-types | (no errors) | Types are infallible constructors |
| pf-cwe::attack_mapping | Returns empty vec | Lookup miss is not an error |
| pf-cwe::compliance_data | Returns empty vec | Lookup miss is not an error |
| pf-composer::graph_builder | Infallible (empty steps → empty graph) | |
| pf-composer::scoring | Infallible (NaN → 0.0) | |
| pf-cli::dashboard_store | `DashboardError` (thiserror) | DB + parse errors |
| pf-cli::dashboard_api | HTTP status codes | 404, 400, 500 |
| pf-terraform | `TerraformError` (thiserror) | Unsupported resource errors |
| pf-workflow::enrichment | Infallible (log + skip) | Enrichers never panic |

---

## 11. Backward Compatibility Guarantees

1. **Serialization**: All new fields have `#[serde(default)]` — old JSON deserializes without error.
2. **`AzureResourceType`**: Unchanged. `CloudResourceType::Azure(AzureResourceType)` wraps it.
3. **`Resource.resource_type`**: Remains `AzureResourceType`. New `cloud_resource_type` field is additive.
4. **`Weakness.mitre_techniques`**: Retained alongside `attack_techniques`.
5. **`MergedFinding`**: New fields are `skip_serializing_if` — old consumers see identical JSON for unset fields.
6. **Existing tests**: Zero changes to existing test expectations.

---

## 12. Dependency Budget

| Crate | New External Deps | Justification |
|-------|-------------------|---------------|
| pf-cli | `rust-embed 8.x` | Embed dashboard static files |
| All others | None | Use existing: serde, thiserror, rusqlite, axum, tokio |
