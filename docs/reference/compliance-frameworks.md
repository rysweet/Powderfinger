# Compliance Framework Reference

Supported compliance frameworks, control-to-CWE mappings, and report schemas.

## Supported Frameworks

| Framework | Version | Controls | CWE Coverage | Flag |
|-----------|---------|----------|-------------- |------|
| NIST 800-53 | rev5 | 74 | 168 CWEs | `nist-800-53` |
| CIS Azure Benchmark | 2.0 | 48 | 92 CWEs | `cis-azure` |
| PCI DSS | 4.0 | 31 | 67 CWEs | `pci-dss` |
| SOC 2 Type II | 2017 | 22 | 54 CWEs | `soc2` |

## Types

All types are in `pf_types::compliance` and derive
`Serialize, Deserialize, Debug, Clone, PartialEq, Eq`.

### ComplianceFramework

```rust
pub enum ComplianceFramework {
    Nist80053,
    CisAzure,
    PciDss,
    Soc2,
}
```

### ComplianceControl

```rust
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework_version: String,
}
```

The `framework_version` field tracks which version of the framework the
control maps to (e.g., `"rev5"` for NIST 800-53, `"2.0"` for CIS Azure).
This field is always populated in report output.

### ComplianceMapping

```rust
pub struct ComplianceMapping {
    pub controls: Vec<ComplianceControl>,
}
```

**Methods:**

| Method | Signature | Description |
|--------|-----------|-------------|
| `frameworks` | `(&self) -> Vec<&ComplianceFramework>` | Distinct frameworks in this mapping |
| `by_framework` | `(&self, fw: &ComplianceFramework) -> Vec<&ComplianceControl>` | Controls for a specific framework |
| `is_empty` | `(&self) -> bool` | True if no controls mapped |
| `control_count` | `(&self) -> usize` | Total controls across all frameworks |

## CWE → Control Mappings

The mapping data is embedded in `pf_cwe::compliance_data`. It maps CWE IDs to
compliance controls. The data uses control IDs and generic titles only — no
copyrighted description text from CIS or other frameworks.

### NIST 800-53 rev5 (Selected Mappings)

| Control | Family | Title | CWEs |
|---------|--------|-------|------|
| AC-2 | Access Control | Account Management | CWE-269, CWE-284, CWE-732 |
| AC-6 | Access Control | Least Privilege | CWE-250, CWE-269, CWE-284 |
| AU-2 | Audit | Event Logging | CWE-778 |
| AU-3 | Audit | Content of Audit Records | CWE-532, CWE-778 |
| IA-5 | Identification | Authenticator Management | CWE-521, CWE-522, CWE-798 |
| SC-8 | System Comms | Transmission Confidentiality | CWE-311, CWE-319 |
| SC-12 | System Comms | Crypto Key Management | CWE-320, CWE-327 |
| SC-28 | System Comms | Protection of Data at Rest | CWE-311, CWE-312 |
| SI-10 | System Integrity | Input Validation | CWE-20, CWE-79, CWE-89 |

### CIS Azure Benchmark 2.0 (Selected Mappings)

| Control | Title | CWEs |
|---------|-------|------|
| 1.1 | MFA for Privileged Users | CWE-287, CWE-308 |
| 2.1 | Security Center Enabled | CWE-778 |
| 3.1 | Storage Encryption | CWE-311, CWE-312 |
| 4.1 | SQL Auditing Enabled | CWE-778 |
| 5.1 | Diagnostic Logging | CWE-532, CWE-778 |
| 6.1 | Network Security Groups | CWE-284, CWE-732 |
| 7.1 | VM Disk Encryption | CWE-311 |

### PCI DSS 4.0 (Selected Mappings)

| Control | Title | CWEs |
|---------|-------|------|
| 1.2 | Network Segmentation | CWE-284, CWE-732 |
| 2.2 | Secure Configurations | CWE-16, CWE-276 |
| 3.4 | Data Encryption | CWE-311, CWE-312 |
| 6.2 | Secure Development | CWE-79, CWE-89, CWE-94 |
| 8.3 | Strong Authentication | CWE-287, CWE-521, CWE-522 |
| 10.2 | Audit Logging | CWE-778 |

### SOC 2 Type II (Selected Mappings)

| Control | Title | CWEs |
|---------|-------|------|
| CC6.1 | Logical Access | CWE-284, CWE-287, CWE-732 |
| CC6.3 | Role-Based Access | CWE-250, CWE-269 |
| CC6.6 | System Boundaries | CWE-284, CWE-918 |
| CC6.7 | Data Transmission | CWE-311, CWE-319 |
| CC7.2 | Monitoring | CWE-778 |
| CC8.1 | Change Management | CWE-16 |

## Enrichment API

The compliance enricher is part of the finding enrichment pipeline:

```rust
use pf_workflow::enrichment::{EnrichmentPipeline, ComplianceEnricher};

let mut pipeline = EnrichmentPipeline::new();
pipeline
    .add(ComplianceEnricher::new())
    .add(AttackEnricher::new());

let enriched = pipeline.enrich(findings);
// Each finding now has a .compliance field with matched controls
```

The enricher:

1. Looks up the finding's CWE ID in the compliance mapping table
2. Returns all matching controls across all frameworks
3. Populates `framework_version` on each control
4. Does **not** overwrite agent-provided compliance data

## Report Schema

### JSON Report

```json
{
  "framework": "nist-800-53",
  "framework_version": "rev5",
  "generated_at": "2026-04-18T12:00:00Z",
  "findings_analyzed": 47,
  "controls_total": 74,
  "controls_with_findings": 31,
  "controls": [
    {
      "control_id": "AC-2",
      "title": "Account Management",
      "family": "Access Control",
      "framework_version": "rev5",
      "finding_count": 3,
      "finding_ids": ["f-rbac-01", "f-rbac-03", "f-rbac-07"],
      "severities": { "high": 2, "medium": 1 }
    }
  ],
  "disclaimer": "This report maps detected weaknesses to framework controls for informational purposes only. It does not constitute a compliance certification or audit."
}
```

### SARIF Compliance Property

When `--compliance` is passed to investigation:

```json
{
  "ruleId": "PF-CWE-522",
  "properties": {
    "compliance": {
      "nist-800-53": {
        "controls": ["IA-5", "SC-12"],
        "version": "rev5"
      },
      "pci-dss": {
        "controls": ["8.3"],
        "version": "4.0"
      }
    }
  }
}
```

## Licensing

- **NIST 800-53**: Public domain (US Government work)
- **CIS Benchmarks**: Control IDs and generic titles only — no CIS copyrighted description text
- **PCI DSS**: Control IDs and titles from publicly available standard summary
- **SOC 2**: Trust Services Criteria names from AICPA public documentation

## See Also

- [How to Generate Compliance Reports](../howto/compliance-reports.md) — CLI usage guide
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How compliance maps into findings
- [CWE & OWASP Coverage](../concepts/cwe-owasp-coverage.md) — CWE catalog coverage
