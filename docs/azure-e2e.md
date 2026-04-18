# Real Azure end-to-end harness

The script at [`tests/azure-e2e/run.sh`](https://github.com/cloud-ecosystem-security/Powderfinger/blob/main/tests/azure-e2e/run.sh) exercises
Powderfinger against a live Azure subscription:

1. Generate Terraform for a CWE template (`powderfinger deploy-cwe`).
2. Post-process the HCL so resource names are unique per run and the resource
   group matches a newly-minted `rg-pftest-<epoch>`.
3. `terraform init && terraform apply` to deploy.
4. `powderfinger investigate run --subscription … --resource-group …` to scan.
5. Verify the expected CWE rule fired on the deployed resources.
6. `az group delete --yes --no-wait` tear-down (runs from an `EXIT` trap so
   resources are cleaned up even on failure).

## Prerequisites

| Tool        | How to get it |
|-------------|---------------|
| `az` CLI    | https://learn.microsoft.com/cli/azure/install-azure-cli |
| `terraform` | https://developer.hashicorp.com/terraform/downloads (tested with 1.12) |
| `jq`        | `apt install jq` (or equivalent) |
| `python3`   | Any 3.x; used for in-place `main.tf` rewriting |
| `powderfinger` | `cargo build --bin powderfinger` from the repo root |

You must also have an authenticated Azure session with permission to create
resource groups, Key Vaults, Log Analytics workspaces, and Web Apps:

```bash
az login
az account set --subscription <subscription-id>
```

The script reads `az account show` to discover the subscription and tenant;
there are no hardcoded IDs.

## How to run

```bash
# Build the binary once
cargo build --bin powderfinger

# Run the default CWE-532 scenario
tests/azure-e2e/run.sh

# Run a different CWE
tests/azure-e2e/run.sh CWE-798

# Override the region
LOCATION=westus2 tests/azure-e2e/run.sh
```

Exit codes:

| Code | Meaning |
|------|---------|
| 0    | Deploy + scan + finding verified + tear-down OK |
| 1    | Missing prerequisites |
| 2    | `terraform apply` failed |
| 3    | CWE finding was not produced |
| 4    | Tear-down failed — check the RG echoed in the log |

All artefacts land under `tests/azure-e2e/out/<cwe>-<timestamp>/`:

- `tf/` — generated + post-processed Terraform and state
- `findings/investigation-report.json` — full JSON scanner output
- `findings/findings.sarif` — SARIF for IDE/CI consumption
- `apply.log`, `init.log`, `investigate.log` — command-level traces

## What the harness verifies

For each supported CWE the script looks in the investigation report for either:

1. a finding whose `cwe_id` field matches the target CWE and whose
   `resource_id` lives in the resource group provisioned by this harness,
   **or**
2. a finding in that RG whose `evidence` string contains the rule marker
   for the CWE (e.g. `retentionInDays` for CWE-532).

The evidence-text fall-back exists because the investigation pipeline applies
fuzzy deduplication in `pf-workflow/merge.rs`: CWE-532, CWE-200, CWE-209, and
CWE-497 all collapse into a single "info disclosure" family during merge, and
the final finding is relabeled with one canonical CWE. The rule evidence is
preserved intact in the merged finding's `evidence` field, so the harness
checks that signal instead of the label the merge step happened to pick.

| CWE       | Rule marker (substring match on `evidence`) |
|-----------|---------------------------------------------|
| `CWE-532` | `retentionInDays`                           |
| `CWE-798` | `hardcoded`                                 |

## Cost estimate

A successful CWE-532 run deploys:

| Resource                          | Approx. monthly cost | Time held |
|-----------------------------------|----------------------|-----------|
| `azurerm_resource_group`          | free                 | ~4 min    |
| `azurerm_service_plan` (B1 Linux) | ~$13/mo              | ~4 min    |
| `azurerm_log_analytics_workspace` (PerGB2018) | pay-per-GB | ~4 min    |
| `azurerm_key_vault` (standard)    | ~$0.03 per 10k ops   | ~4 min    |
| `azurerm_linux_web_app`           | billed via service plan | ~4 min |

Amortised, a single run is well under **$0.01** (the service plan dominates
and four minutes of a B1 is about US $0.0012 at list price). The Key Vault
remains soft-deleted for the configured retention window after `az group
delete`; it does not accrue charges while soft-deleted.

## Actual run (2026-04-16)

```
subscription: 9b00bc5e-9abc-45de-9958-02a9d9277b16  (DefenderATEVET17)
tenant:       3cd87a41-1f61-4aef-a212-cefdecd9a2d1
region:       eastus
resource grp: rg-pftest-1776372462
cwe:          CWE-532

terraform apply complete at 20:51:01 (3m18s after init)
  6 resources created:
    azurerm_resource_group.killchain          rg-pftest-1776372462
    azurerm_service_plan.plan                 pf-plan (Linux B1)
    azurerm_log_analytics_workspace.killchain log-cwe532-69e14aee (retention_in_days=30)
    azurerm_key_vault.vulnerable              kv-cwe532-69e14aee
    azurerm_linux_web_app.vulnerable          app-cwe532-69e14aee
    random_string.suffix

investigation: 17s, 291 findings in the filtered RG-scope
  findings in rg-pftest-1776372462: 22 (cap dropped by fuzzy merge)
  findings with evidence ~ "retentionInDays": 1
    cwe_id   : CWE-200 (after family merge)
    resource : /.../rg-pftest-1776372462/providers/Microsoft.Web/sites/app-cwe532-69e14aee
    evidence : "[static-scanner] retentionInDays is 30, minimum required is 90
                ---
                [static-scanner] Client certificate not enabled"

✓ CWE-532 rule fired on deployed resources in rg-pftest-1776372462
✓ e2e harness succeeded for CWE-532

teardown: az group delete --name rg-pftest-1776372462 --yes --no-wait  (queued)
total wall time: ~4 min
```

## Known limitations

- **Fuzzy dedup hides the label.** The investigation merge stage collapses
  CWE-532 into the info-disclosure family (`CWE-DISCLOSURE`) and relabels the
  winning finding with whichever CWE the merge picks. The harness works around
  this by matching on the rule's evidence text; if the merge layer is changed
  to preserve distinct CWE labels, update the verification in `run.sh` and
  remove the fall-back.

- **CWE-798 is best-effort.** The scanner's CWE-798 rule looks for
  credential-shaped strings in resource properties, but the current terrain
  rule for CWE-798 deploys a plain Web App + Key Vault + App Service plan
  with no embedded credential. The harness will run but the evidence check
  will fail until either the terrain rule plants a hard-coded credential in
  the deployed template or the scanner rule is broadened.

- **Enrichment cap of 200.** Without `--resource-group` filtering, large
  subscriptions can push the newly-deployed workspace past the 200-resource
  enrichment cap in `pf-investigate::enrichment`, causing the rule to silently
  miss the deployed workspace. The harness always passes the RG filter to keep
  the scan deterministic.

- **Key Vault deletion is slow.** `terraform destroy` takes 5–10 minutes to
  remove the Key Vault, so the harness skips it and relies on
  `az group delete --yes --no-wait`. The RG (and all its children) are reaped
  asynchronously by ARM.
