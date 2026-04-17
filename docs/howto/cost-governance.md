# Cost Governance: Pre-flight Estimator and `--max-cost` Gate

Powderfinger deploys intentionally vulnerable Azure infrastructure. Even
benign-looking killchains can light up multiple VMs, SQL databases, Cosmos
accounts, and app-service plans — quickly racking up real Azure charges.

The `pf-deployer` crate ships a **pre-flight cost estimator** that inspects
generated Terraform before it is applied, prints an estimated monthly USD
cost, and optionally **aborts deployment** when the estimate exceeds a
user-supplied ceiling.

## How it works

1. `powderfinger deploy` / `powderfinger scenario` generates the
   `main.tf`, `providers.tf`, `variables.tf`, and `outputs.tf` files as
   usual.
2. If a `terraform show -json` plan (`plan.json`) is available in the
   output directory, the estimator parses it; otherwise it falls back to
   counting `resource "..."` declarations in the raw HCL.
3. Each resource type is multiplied by the static
   [pricing table](https://github.com/cloud-ecosystem-security/Powderfinger/blob/main/crates/pf-deployer/src/pricing.rs) — approximate
   list prices from the Azure retail pricing pages.
4. A **20% safety buffer** is applied to cover data-transfer egress,
   operations, and other variable charges the static table cannot know
   about.
5. The estimate is printed; if `--max-cost <USD>` is set and exceeded,
   the process exits with code **6** without touching Azure.

## Usage

### Deploy with a hard ceiling

```bash
powderfinger deploy CWE-89 CWE-798 \
    --output-dir ./deploy \
    --apply \
    --max-cost 150
```

* Estimate below `$150/mo` → deployment proceeds.
* Estimate above → process prints the report, emits
  `❌ Cost gate: estimated $X/mo exceeds --max-cost $150/mo`, and exits
  with status **6**. Nothing is created in Azure.

### Estimate only (no deploy)

```bash
powderfinger deploy CWE-89 --estimate-cost
powderfinger scenario "SQL injection and weak crypto" --estimate-cost
```

Generates the Terraform, prints the cost report, and exits 0. Useful in
CI to fail budgets early, e.g.:

```bash
powderfinger scenario owasp-top10 \
    --action generate \
    --max-cost 500 \
    --output-dir ./ci-budget-check
```

### Sample report

```
╔══ Pre-flight Cost Estimate ══╗
║ Source: hcl
║ Resource types: 6
╠════════════════════════════════╣
║ azurerm_linux_virtual_machine     x 2  $   72.40/mo  (B2s Linux (~$36/mo))
║ azurerm_service_plan              x 1  $   54.75/mo  (B1 Linux plan (~$55/mo))
║ azurerm_mssql_database            x 1  $   15.00/mo  (Basic/S0 (~$15/mo))
║ azurerm_log_analytics_workspace   x 1  $   10.00/mo  (Pay-as-you-go (~$10/mo))
║ azurerm_public_ip                 x 2  $    7.30/mo  (Standard Static IPv4)
║ azurerm_storage_account           x 1  $    5.00/mo  (LRS hot, <100GB)
╠════════════════════════════════╣
║ Base:     $164.45/mo
║ Buffer:   x1.20 (+20%)
║ ESTIMATE: $197.34/mo (approximate)
╚════════════════════════════════╝
  Note: prices are approximate list prices from Azure retail docs.
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Success, or `--estimate-cost` printed the report |
| `1`  | Generic error (unchanged) |
| `6`  | **Cost gate failure**: estimate exceeded `--max-cost` |

Scripts can rely on exit 6 being reserved for budget rejection:

```bash
powderfinger deploy CWE-89 --apply --max-cost 50
case $? in
  0) echo "deployed under budget" ;;
  6) echo "rejected: over budget" ;;
  *) echo "other failure" ;;
esac
```

## Pricing table caveats

The table in `crates/pf-deployer/src/pricing.rs` is:

* **Approximate** — rounded from the public Azure retail pricing pages.
  Real prices depend on region, commitment tiers, reservations, and
  current promotions.
* **Region-agnostic** — single USD value per resource type, roughly
  tracking East US / West Europe list prices.
* **Static** — updated by hand, not pulled from the Azure Retail Prices
  API. Re-check annually.
* **Conservative for compute** — assumes continuously-running B-series
  VMs. Short-lived demo deployments will be cheaper; production-sized
  VMs will be far more expensive.

The 20% buffer compensates for the largest known omissions: egress
bandwidth, Log Analytics ingestion volume spikes, and bursts of data
operations on storage/Cosmos. The buffer is **not** a substitute for
reviewing the itemized report.

## Adding new resource types

1. Add the `azurerm_<type>` entry to
   `pricing_table()` in `crates/pf-deployer/src/pricing.rs`.
2. Source the price from the Azure retail docs and record a short note
   (SKU assumption + monthly rate).
3. If the logical bucket is new, consider whether it should be added to
   `required_logical_buckets()` so tests flag future regressions.
4. `cargo test -p pf-deployer` — the table coverage test will fail if a
   required logical bucket is missing.

## Related commands

* `powderfinger deploy ... --max-cost <USD>` — gate on estimate.
* `powderfinger deploy ... --estimate-cost` — estimate-only.
* `powderfinger scenario <desc> ... --max-cost <USD>` — same, for scenarios.
* `powderfinger scenario <desc> --action generate --estimate-cost` —
  generate terraform and estimate without deploying.
