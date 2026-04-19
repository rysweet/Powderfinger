# Compliance Mapping

Powderfinger maps CWE findings to compliance framework controls, giving you
a compliance posture view alongside the technical weakness view.

## Supported Frameworks

| Framework | Controls Mapped | Scope |
|-----------|----------------|-------|
| CIS Azure Benchmark v2.0 | ~30 controls | Azure resource configuration |
| NIST 800-53 Rev 5 | ~30 controls | Federal information systems |
| SOC 2 Type II | ~30 controls | Service organization trust principles |

Each CWE in the embedded catalog carries zero or more `ComplianceMapping`
entries. A single CWE may map to controls in multiple frameworks — for
example, CWE-311 (Missing Encryption of Sensitive Data) maps to:

- **CIS Azure 4.1** — Ensure storage account encryption
- **NIST 800-53 SC-28** — Protection of Information at Rest
- **SOC 2 CC6.1** — Logical and physical access controls

## Data Model

```
ComplianceFramework        "CIS Azure Benchmark v2.0"
  └── ComplianceMapping
        ├── control_id     "4.1"
        ├── control_name   "Ensure storage account default network access..."
        ├── cwe_id         "CWE-311"
        └── rationale      "Storage without encryption violates SC-28..."
```

Three types live in `pf-types::compliance`:

| Type | Purpose |
|------|---------|
| `ComplianceFramework` | Framework identity (name, version, description) |
| `ComplianceMapping` | Single CWE → control binding with rationale |
| `ComplianceSummary` | Roll-up: controls covered vs total per framework |

All types derive `Serialize, Deserialize, Debug, Clone`.

## Lookup API

The `pf-cwe::compliance` module exposes two functions:

```rust
/// All compliance mappings for a given CWE.
pub fn compliance_for_cwe(cwe_id: &str) -> Vec<ComplianceMapping>;

/// All CWEs that map to a given framework.
pub fn cwes_for_framework(framework: &str) -> Vec<ComplianceMapping>;
```

The backing data is a lazily-initialized static `HashMap` (via `LazyLock`)
in `pf-cwe::compliance_data` covering ~30 CWEs × 3 frameworks (~90 total
mappings). Initialized on first access, no network calls, no config files
— the data ships with the binary.

## Finding Enrichment

During investigation, findings are enriched with compliance data by calling
`enrich_compliance()` in `pf-agent::context`. This function looks up the
finding's CWE ID via `compliance_for_cwe()` and populates the `compliance`
field. Both static scanner and LLM agent findings are enriched the same way
— callers invoke `enrich_compliance()` explicitly after constructing findings.

## Output Integration

Compliance data flows into three output formats:

1. **SARIF** — Each result's `properties` block includes a `compliance` array
   with framework, control ID, and control name per mapping.
2. **HTML Dashboard** — The compliance report adds a per-framework coverage
   table and a compliance-by-CWE drill-down section.
3. **JSON** — The raw `Finding` JSON includes the full `compliance` vec.

## Architecture Fit

Compliance mapping follows the same pattern as ATT&CK enrichment: static
data in `pf-cwe` (lazily initialized), lookup API at the crate boundary,
explicit enrichment via `enrich_compliance()` in `pf-agent`, and output in
SARIF + HTML. No new crate dependencies. No runtime data fetching.

```mermaid
graph LR
    CWE[pf-cwe<br/>compliance_data] --> API[compliance_for_cwe]
    API --> Finding[pf-agent::Finding<br/>compliance field]
    Finding --> SARIF[SARIF properties.compliance]
    Finding --> HTML[HTML compliance table]
    Finding --> JSON[JSON output]
```
