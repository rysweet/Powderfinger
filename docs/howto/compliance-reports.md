# How to Generate Compliance Reports

Map investigation findings to compliance framework controls and generate
auditor-ready reports.

## Prerequisites

A completed investigation run (`powderfinger investigate run`).

## Quick Start

```bash
# Generate a NIST 800-53 compliance report
powderfinger compliance report ./investigate --framework nist-800-53

# Generate for all frameworks
powderfinger compliance report ./investigate
```

## Supported Frameworks

| Framework | Flag Value | Controls Mapped |
|-----------|------------|-----------------|
| NIST 800-53 rev5 | `nist-800-53` | 74 controls |
| CIS Azure Benchmark 2.0 | `cis-azure` | 48 controls |
| PCI DSS 4.0 | `pci-dss` | 31 controls |
| SOC 2 Type II | `soc2` | 22 controls |

When `--framework` is omitted, all four frameworks are included in the report.

## Report Formats

### Table (default)

```bash
powderfinger compliance report ./investigate --framework nist-800-53
```

```
NIST 800-53 rev5 Compliance Report
  Findings analyzed: 47
  Controls mapped: 31 / 74
  Gaps: 43 controls with no finding coverage

  CONTROL    FAMILY              TITLE                           FINDINGS  STATUS
  ────────────────────────────────────────────────────────────────────────────────
  AC-2       Access Control      Account Management              3         ⚠ FINDING
  AC-6       Access Control      Least Privilege                 5         ⚠ FINDING
  AU-2       Audit               Event Logging                   0         ✓ NO FINDING
  IA-5       Identification      Authenticator Management        2         ⚠ FINDING
  SC-8       System Comms        Transmission Confidentiality    1         ⚠ FINDING
  ...

  ⚠ This report maps detected weaknesses to framework controls for informational
    purposes only. It does not constitute a compliance certification or audit.
```

### JSON

```bash
powderfinger compliance report ./investigate \
    --framework nist-800-53 \
    --format json \
    -o compliance.json
```

```json
{
  "framework": "nist-800-53",
  "framework_version": "rev5",
  "findings_analyzed": 47,
  "controls": [
    {
      "control_id": "AC-2",
      "title": "Account Management",
      "family": "Access Control",
      "framework_version": "rev5",
      "finding_count": 3,
      "finding_ids": ["f-rbac-01", "f-rbac-03", "f-rbac-07"]
    }
  ],
  "disclaimer": "This report maps detected weaknesses to framework controls for informational purposes only."
}
```

### SARIF (with compliance annotations)

```bash
powderfinger investigate run $TENANT_ID \
    --format sarif \
    --compliance nist-800-53 \
    -O findings-with-compliance.sarif
```

When `--compliance` is passed to `investigate run --format sarif`, each SARIF
result gains a `compliance` property:

```json
{
  "ruleId": "PF-CWE-522",
  "properties": {
    "severity": "high",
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

## Filter by Framework

Generate reports for a single framework to reduce noise:

```bash
powderfinger compliance report ./investigate --framework pci-dss
```

## List Available Controls

See which CWEs map to which controls:

```bash
powderfinger compliance list --framework cis-azure
```

```
CIS Azure Benchmark 2.0 — Control Mappings

  CONTROL    TITLE                              MAPPED CWEs
  ──────────────────────────────────────────────────────────
  1.1        Ensure MFA for privileged users    CWE-287, CWE-308
  2.1        Ensure Security Center enabled     CWE-778
  3.1        Ensure Storage encrypted           CWE-311, CWE-312
  ...
```

## Coverage Statistics

Check how well your investigation covers a framework:

```bash
powderfinger compliance coverage --framework nist-800-53
```

```
NIST 800-53 rev5 Coverage
  Total controls: 74
  Controls with CWE mappings: 74 (100%)
  Controls with terrain rules: 51 (69%)
  Controls with scanner rules: 38 (51%)
```

## Multi-Cloud Compliance

Compliance reports work identically across providers. The framework mappings
are CWE-based, not provider-specific:

```bash
# Azure investigation
powderfinger investigate run $TENANT_ID --format sarif --compliance pci-dss

# AWS investigation (same compliance output format)
powderfinger investigate run $ACCOUNT_ID --provider aws --format sarif --compliance pci-dss
```

## Disclaimer

!!! warning "Not a Compliance Certification"
    Compliance reports map detected weaknesses to framework controls for
    **informational purposes only**. They do not constitute a compliance
    certification, audit, or attestation. Consult a qualified auditor for
    formal compliance assessments.

All report formats include this disclaimer automatically.

## See Also

- [Compliance Framework Reference](../reference/compliance-frameworks.md) — Full control mapping tables
- [Enrichment Pipeline](../concepts/enrichment-pipeline.md) — How compliance data flows through findings
- [Investigate a Tenant](investigate-tenant.md) — Running the investigation that feeds compliance reports
