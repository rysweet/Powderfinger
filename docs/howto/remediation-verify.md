# Remediation Verification Loop

The `powderfinger remediate` subcommand closes the detection loop: given the `run_id` of a prior deployment or investigation, it loads the findings, applies Terraform-based fixes in place, and re-scans to confirm the weaknesses are gone.

```
deploy / investigate  →  findings  →  remediate  →  re-scan  →  verified clean
```

This page is a task-oriented how-to. For a full flag reference, see [CLI Reference → remediate](../reference/cli.md#remediate).

## When to Use This

- You deployed a vulnerable environment (`powderfinger deploy` or `pipeline`) and want to verify that applying the canned fix removes the finding.
- You ran `powderfinger investigate` against a real tenant and want to apply and re-verify the Terraform fixes recommended by the remediation planner.
- You are building an evaluation scenario that needs a concrete before/after metric.

## Prerequisites

- A run directory from a previous `deploy`, `pipeline`, or `investigate` invocation, for example `./output/CWE-532-abc123/`. The directory name must end with `-<run_id>`.
- **Optional but recommended:** the `terraform` CLI on `PATH`. If it is not installed, `remediate` falls back to a synthetic re-scan (see [Terraform-Optional Fallback](#terraform-optional-fallback)).
- **Optional:** `AZURE_*` credentials or `az login`, plus `--subscription <ID>`, if you want the apply step to push changes to a live Azure subscription.

## Quick Start

```bash
powderfinger remediate run abc123 --output-dir ./output
```

Example output:

```text
🔧 Remediating run abc123 (CWE-532)
   run_dir:  ./output/CWE-532-abc123
   findings: loaded 3 from findings.json

📝 Writing remediation.tf
   ✓ CWE-532 → Key Vault secret reference template
   ✓ CWE-798 → managed-identity template
   ⚠ CWE-611 → no remediation template available

🚀 terraform apply -auto-approve    [ok, 2 resources changed]
🔎 Re-scanning run directory…

── Remediation Report ──────────────────────────────
Before: 3 findings
After:  1 finding
Fixed:     CWE-532, CWE-798
Remaining: CWE-611 (no remediation template available)
Terraform applied: true
Re-scanned live:   true
────────────────────────────────────────────────────
```

## Command Syntax

```
powderfinger remediate run <RUN_ID> [OPTIONS]
```

| Argument / Flag | Description | Default |
|---|---|---|
| `RUN_ID` | Alphanumeric+hyphen run identifier suffix on the run directory name. | *required* |
| `--output-dir <DIR>` | Root directory containing `<chain-or-cwe-id>-<run_id>/`. | `./output` |
| `--subscription <ID>` | Azure subscription ID; exported as `ARM_SUBSCRIPTION_ID` before `terraform apply`. | unset |
| `--json` | Emit the full `RemediationReport` as JSON on stdout (suppresses the human table). | `false` |

## How It Works

1. **Discover the run directory.** `remediate` scans `<output_dir>` for a single child directory whose name ends with `-<RUN_ID>`. The remainder is treated as the CWE or chain ID (e.g. `CWE-532-abc123` → `CWE-532`).
2. **Load findings.** In priority order:
   1. `<run_dir>/findings.json` (array of `Finding`)
   2. `<run_dir>/investigation-report.json` (`.findings` field)
   3. Re-invoke the `pf-investigate` scanner against `<run_dir>`.
3. **Plan remediations.** Each finding is passed through `pf_workflow::remediation::plan_remediation`. Templates exist for: storage misconfig, SQL exposure, Key Vault, NSG, web app, container, identity, monitoring, plus the new **CWE-22** (path traversal), **CWE-79** (XSS via App Gateway WAF), and **CWE-200** (information exposure).
4. **Write `remediation.tf`.** All HCL fix snippets are concatenated into `<run_dir>/remediation.tf`, alongside the existing `main.tf`.
5. **Apply.** If `terraform` is available on `PATH`, `remediate` runs `terraform init` followed by `terraform apply -auto-approve` inside `<run_dir>`.
6. **Re-scan.** When the apply succeeded, the scanner re-runs against the directory and produces the authoritative `after` set. Otherwise, the synthetic fallback is used.
7. **Report.** A `RemediationReport` is printed as a human table or as JSON with `--json`.

> **Note — append-only writes.** `remediate` **appends** HCL snippets to `<run_dir>/remediation.tf`; it does not truncate or deduplicate across runs. If you re-run `remediate` against the same run directory, delete `remediation.tf` first for a clean slate. `remediation.tf` shares the same Terraform state as `main.tf`, so `terraform apply` operates on the union of both files — relevant when pointing at live tenants.

## Terraform-Optional Fallback

If `terraform` is not installed or the apply fails, `remediate` still produces a meaningful report:

- `terraform_applied` = `false`, `rescanned_live` = `false`.
- A finding is counted as "fixed" if and only if its `(cwe_id, resource_id)` pair has a non-empty `terraform_fix` produced by `plan_remediation`. Findings on the same CWE against a different resource stay in `remaining_cwes`.
- All other findings remain in `remaining_cwes`.
- The command exits with status `0` — the fallback is the intended behavior in offline/CI environments.

This guarantees `after ⊆ before` in fallback mode, so the report is always self-consistent.

## `RemediationReport` Schema

With `--json`, stdout is a single JSON object:

```json
{
  "run_id": "abc123",
  "run_dir": "./output/CWE-532-abc123",
  "cwe_id": "CWE-532",
  "before_count": 3,
  "after_count": 1,
  "fixed_cwes": ["CWE-532", "CWE-798"],
  "remaining_cwes": ["CWE-611"],
  "templates_without_coverage": ["CWE-611"],
  "terraform_applied": true,
  "rescanned_live": true
}
```

All string vectors are sorted and deduped. `fixed_cwes` and `remaining_cwes` are disjoint. `cwe_id` is the prefix of the run directory name (everything before the trailing `-<run_id>`); for chain runs this may be a chain identifier such as `nationfirst` rather than a canonical `CWE-NNN`.

## Examples

### Verify a deployed weakness is detectable *and* fixable

```bash
# 1. deploy
RUN=$(powderfinger deploy CWE-532 --output-dir ./output | awk '/run_id/ {print $2}')

# 2. investigate (populates findings.json in the run dir)
powderfinger investigate run <TENANT_ID> --output-dir ./output/CWE-532-$RUN

# 3. remediate + re-scan
powderfinger remediate run "$RUN" --output-dir ./output
```

### Offline CI check (no Azure, no Terraform)

```bash
# Uses the synthetic fallback; exits 0 if report.fixed_cwes covers all templated CWEs.
powderfinger remediate run "$RUN" --output-dir ./output --json \
  | jq -e '.fixed_cwes | length > 0'
```

### Target a specific subscription for apply

```bash
powderfinger remediate run abc123 \
  --output-dir ./output \
  --subscription 00000000-0000-0000-0000-000000000000
```

## Supported Remediation Templates

| CWE | Template family | Example fix |
|---|---|---|
| CWE-22 | Web App path traversal | `WEBSITE_RUN_FROM_PACKAGE=1`, enable `http_logs` |
| CWE-79 | App Gateway WAF | `azurerm_web_application_firewall_policy` with OWASP 3.2, `mode = "Prevention"` |
| CWE-200 | Storage info exposure | `allow_nested_items_to_be_public=false`, `public_network_access_enabled=false`, 30d soft delete |
| CWE-532 | Secrets in logs | Key Vault reference + `logs.application_logs.azure_blob_storage.retention_in_days` |
| CWE-798 | Hardcoded credentials | Swap to managed identity (`identity { type = "SystemAssigned" }`) |
| CWE-284 | Network exposure (NSG family) | Tighten `security_rule` source prefixes |
| CWE-89  | SQL exposure | Disable public network access, enable AAD-only auth |
| CWE-778 | Monitoring gaps | Enable `azurerm_monitor_diagnostic_setting` |

For findings whose CWE has no template, the remediate command lists them under `templates_without_coverage` so you can file follow-up issues.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Report produced successfully (including fallback). |
| `2` | Invalid `run_id` (non-alphanumeric/hyphen). |
| `3` | Run directory not found under `--output-dir`. |
| `4` | Findings could not be loaded *and* the scanner re-run fallback also failed. |
| `5` | Irrecoverable I/O or serialization error. |

A non-zero exit never occurs solely because `terraform` is missing — that is a first-class fallback.

## See Also

- [Investigate a Tenant](investigate-tenant.md)
- [Generate Killchains](generate-killchain.md)
- [CLI Reference](../reference/cli.md)
- [Architecture — Remediation](../concepts/architecture.md)
