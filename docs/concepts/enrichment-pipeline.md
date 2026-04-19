# Enrichment Pipeline

How investigation findings flow through ATT&CK and compliance enrichers to
produce fully annotated results.

## The Problem

Raw investigation findings contain a CWE ID, severity, resource, and message —
but lack the context that security teams need for prioritization and reporting:

- Which MITRE ATT&CK techniques does this weakness enable?
- Which compliance controls does it violate?
- How does it connect to other findings in an attack path?

The enrichment pipeline adds this context automatically.

## Pipeline Architecture

```mermaid
graph LR
    subgraph Input
        SF[Static Scanner<br/>Findings]
        AF[Agent<br/>Findings]
    end

    subgraph Merge
        FM[Finding Merger<br/>Deduplication]
    end

    subgraph Enrichment["Enrichment Pipeline"]
        AE[ATT&CK Enricher]
        CE[Compliance Enricher]
    end

    subgraph Output
        SARIF[SARIF Report]
        HTML[HTML Report]
        DASH[Findings Dashboard]
        GRAPH[Attack Graph]
        COMP[Compliance Report]
    end

    SF --> FM
    AF --> FM
    FM --> AE
    AE --> CE
    CE --> SARIF
    CE --> HTML
    CE --> DASH
    CE --> GRAPH
    CE --> COMP
```

## Enrichment Stages

### Stage 1: Finding Merge

The merger combines static scanner findings and LLM agent findings:

1. Deduplicate by `(cwe_id, resource_id)` pair
2. Prefer agent findings when both exist (richer context)
3. Merge confidence scores using NaN-aware comparison
4. Preserve all evidence from both sources

### Stage 2: ATT&CK Enrichment

The `AttackEnricher` maps each finding's CWE to MITRE ATT&CK techniques:

```
CWE-798 → [T1552.001 (Credentials in Files), T1078.004 (Cloud Accounts)]
         → Tactics: [Credential Access, Initial Access]
```

The mapping is embedded in `pf_cwe::attack_mapping` — a hand-curated table
covering 249 core CWEs. CWEs without a known mapping simply have an empty
`attack_techniques` field; no error is raised.

**Key rule**: The enricher does **not** overwrite ATT&CK data that was already
provided by an LLM agent. Agent-provided enrichment is considered higher
quality because it accounts for runtime context.

### Stage 3: Compliance Enrichment

The `ComplianceEnricher` maps each finding's CWE to compliance framework
controls:

```
CWE-798 → NIST 800-53: IA-5 (rev5), SC-12 (rev5)
         → PCI DSS: 8.3 (4.0)
         → SOC 2: CC6.1
```

Each control includes its `framework_version` for auditability. The mapping
data uses control IDs and generic titles only — no copyrighted text.

## The FindingEnricher Trait

Enrichers implement the `FindingEnricher` trait:

```rust
pub trait FindingEnricher: Send + Sync {
    fn enrich(&self, finding: &mut MergedFinding);
}
```

The pipeline runs enrichers in registration order. Each enricher receives
a mutable reference to the finding and can add data to it.

### Building a Pipeline

```rust
use pf_workflow::enrichment::{EnrichmentPipeline, AttackEnricher, ComplianceEnricher};

let mut pipeline = EnrichmentPipeline::new();
pipeline
    .add(AttackEnricher::new())
    .add(ComplianceEnricher::new());

// Enrich all findings
for finding in &mut findings {
    pipeline.enrich(finding);
}
```

The `add` method returns `&mut Self` for builder-style chaining.

## Extended Finding Schema

After enrichment, a `MergedFinding` carries:

```rust
pub struct MergedFinding {
    // ... existing fields unchanged ...

    /// ATT&CK techniques mapped from CWE
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,

    /// Compliance framework controls mapped from CWE
    #[serde(default, skip_serializing_if = "ComplianceMapping::is_empty")]
    pub compliance: ComplianceMapping,

    /// Cloud provider (Azure, AWS, or GCP)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<CloudProvider>,
}
```

All new fields use `#[serde(default)]` — findings serialized before the
enrichment feature was added deserialize without error.

## Where Enriched Data Appears

| Output | ATT&CK | Compliance | Graph |
|--------|--------|------------|-------|
| SARIF (`--format sarif`) | `properties.attack.techniques` | `properties.compliance` | N/A |
| HTML (`--format html`) | ATT&CK column with links | Compliance column | N/A |
| Findings dashboard | Technique column | Framework columns | N/A |
| Attack graph | Node `attack_techniques` | N/A | Edge scores |
| Compliance report | N/A | Full control mapping | N/A |

## Enrichment Data Sources

| Data | Source | Size | Update Frequency |
|------|--------|------|-----------------|
| CWE→ATT&CK | `pf_cwe::attack_mapping` | 249 CWEs | Manual curation |
| CWE→Compliance | `pf_cwe::compliance_data` | 249 CWEs | Manual curation |
| ATT&CK Technique→Tactic | `pf_cwe::attack_mapping` | ~100 techniques | Manual curation |

All data is compiled into the binary — no runtime downloads or external
API calls.

## Relationship to Existing ATT&CK Support

The `pf-cwe` crate has always had `technique_to_cwe()` for killchain phase
assignment (see [CWE & OWASP Coverage](cwe-owasp-coverage.md#mitre-attck-mapping)).
The enrichment pipeline builds on this by:

1. Adding the reverse mapping (CWE → techniques) for finding annotation
2. Adding tactic resolution (technique → tactic name)
3. Integrating with the finding merge pipeline so enrichment is automatic
4. Extending SARIF/HTML output with structured ATT&CK properties

## See Also

- [ATT&CK Mapping](cwe-owasp-coverage.md#mitre-attck-mapping) — Existing CWE→ATT&CK table
- [Attack Graph API](../reference/attack-graph-api.md) — How enriched findings become graph nodes
- [Compliance Framework Reference](../reference/compliance-frameworks.md) — Full control mapping tables
- [How to Generate Compliance Reports](../howto/compliance-reports.md) — Using compliance output
- [How to Use the Findings Dashboard](../howto/sarif-dashboard.md) — Viewing enriched findings
