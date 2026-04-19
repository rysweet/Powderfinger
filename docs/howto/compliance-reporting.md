# How to Generate Compliance Reports

Map investigation findings to compliance framework controls and produce
compliance-oriented reports for auditors, GRC teams, and management.

## Prerequisites

- A completed investigation with SARIF output
- No additional configuration — compliance data is embedded

## Quick Start

```bash
# 1. Run an investigation and produce SARIF
powderfinger investigate run <tenant-id> --format sarif -O findings.sarif

# 2. Generate a compliance report
powderfinger report compliance findings.sarif -o compliance.html --open
```

This produces a self-contained HTML page showing compliance posture across
CIS Azure Benchmark, NIST 800-53, and SOC 2.

## What's in the Report

The compliance report contains four sections:

### 1. Framework Summary Cards

One card per framework showing:

- **Controls Addressed** — how many controls have at least one finding
- **Controls Clean** — controls where no findings mapped
- **Coverage %** — percentage of framework controls with CWE coverage in the catalog

### 2. Compliance Coverage Table

A per-framework table listing each control, its mapped CWE(s), and finding
count. Controls with findings are flagged; controls with no mapped CWEs are
marked as out-of-scope.

| Control ID | Control Name | CWEs | Findings | Status |
|-----------|-------------|------|----------|--------|
| CIS 4.1 | Ensure storage encryption | CWE-311 | 3 | ⚠ Fail |
| CIS 4.2 | Ensure HTTPS-only storage | CWE-319 | 0 | ✅ Pass |
| NIST SC-28 | Protection at Rest | CWE-311 | 3 | ⚠ Fail |

### 3. Findings by Framework

Each finding grouped under its compliance control(s), with severity,
resource, and evidence. A single finding may appear under multiple controls
if its CWE maps to more than one.

### 4. Gap Analysis

Lists controls in each framework that have **no CWE mapping** in the
Powderfinger catalog. These represent coverage gaps — areas where
Powderfinger does not yet have detection rules.

## Output Formats

### HTML (default)

```bash
powderfinger report compliance findings.sarif -o compliance.html
```

Self-contained HTML with embedded CSS/JS. Can be opened in any browser,
attached to emails, or hosted on a static file server.

### JSON (planned)

> **Note:** JSON output is planned for a future release. The initial
> implementation produces HTML only.

```bash
powderfinger report compliance findings.sarif --format json -o compliance.json
```

Machine-readable JSON containing the `ComplianceSummary` for each framework
plus the full finding-to-control mapping. Useful for feeding into GRC
platforms or custom dashboards.

## Filtering by Framework (planned)

> **Note:** Framework filtering is planned for a future release. The initial
> implementation reports all three frameworks.

Generate a report for a single framework:

```bash
# CIS Azure only
powderfinger report compliance findings.sarif --framework "CIS Azure"

# NIST 800-53 only
powderfinger report compliance findings.sarif --framework "NIST 800-53"

# SOC 2 only
powderfinger report compliance findings.sarif --framework "SOC 2"
```

## End-to-End Example

```bash
# Investigate a tenant
powderfinger investigate run 3cd87a41-... \
  -g rg-production \
  --pattern swarm \
  --format sarif -O findings.sarif

# Generate both dashboards
powderfinger report dashboard findings.sarif -o security.html
powderfinger report compliance findings.sarif -o compliance.html

# Open in browser
open security.html compliance.html
```

The security dashboard shows technical severity and CWE drill-down. The
compliance dashboard shows the same findings organized by regulatory control.
Both read from the same SARIF file.

## SARIF Compliance Properties

When compliance mappings exist for a finding's CWE, the SARIF output
includes them in the result's `properties`:

```json
{
  "ruleId": "CWE-311",
  "level": "error",
  "message": { "text": "Storage account lacks encryption" },
  "properties": {
    "severity": "high",
    "compliance": [
      {
        "framework": "CIS Azure Benchmark v2.0",
        "control_id": "4.1",
        "control_name": "Ensure storage account default network access rule is deny"
      },
      {
        "framework": "NIST 800-53 Rev 5",
        "control_id": "SC-28",
        "control_name": "Protection of Information at Rest"
      }
    ]
  }
}
```

This enables downstream SARIF consumers (GitHub Advanced Security, Azure
DevOps, VS Code SARIF Viewer) to display compliance context alongside
vulnerability data.

## Continuous Compliance (planned)

> **Note:** Direct integration with the `watch` command for continuous
> compliance monitoring is planned. For now, generate compliance reports
> manually after each investigation run.

You can script periodic compliance checks by combining `investigate` and
`report compliance`:

```bash
# Run investigation and produce SARIF
powderfinger investigate run <tenant-id> --format sarif -O latest.sarif

# Generate compliance report from the output
powderfinger report compliance latest.sarif -o compliance.html
```

Automate this in CI to produce a compliance report on every scheduled scan.

## Extending the Mapping Data

The compliance mapping data is compiled into the `pf-cwe` crate. To add
mappings for additional CWEs or frameworks:

1. Edit `crates/pf-cwe/src/compliance_data.rs`
2. Add entries to the static `COMPLIANCE_MAP` for the target CWE
3. Run `cargo test -p pf-cwe` to validate
4. Rebuild — the new mappings take effect immediately

See [Compliance Mapping (concept)](../concepts/compliance-mapping.md) for the
data model and lookup API.
