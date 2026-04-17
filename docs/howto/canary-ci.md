# Nightly Closed-Loop Canary CI

The canary job exercises the full Powderfinger loop against a live Azure
subscription every night and fails loudly when detection regresses:

```
generate → terraform apply → investigate run → assert CWE in findings → terraform destroy
```

If the investigator stops detecting a CWE that it used to detect, the canary
catches it before the next release.

## Files

| Path                              | Purpose                                   |
| --------------------------------- | ----------------------------------------- |
| `.github/workflows/canary.yml`    | Nightly + `workflow_dispatch` GitHub job  |
| `scripts/canary.sh`               | The closed-loop driver                    |
| `scripts/canary_test.sh`          | Creds-free dry-run unit test (in CI)      |

## How the job runs

- **Schedule:** `0 6 * * *` UTC (nightly ≈ 01:00 ET / 06:00 UTC).
- **Manual trigger:** `workflow_dispatch` with optional `cwe_ids` input.
- **Preflight gate:** a first job checks whether the `AZURE_CREDENTIALS` secret
  is present. If not, the canary job is skipped with a `::notice::` in the run
  log — so PRs from forks and orgs without credentials never fail the job.
- **Login:** `azure/login@v2` consumes `AZURE_CREDENTIALS`, then
  `ARM_SUBSCRIPTION_ID` is exported from `az account show` for Terraform.
- **Artifacts:** `canary-out/` is uploaded on success and failure (14-day
  retention) so you can inspect generated Terraform and raw findings.

## CWE sample

The canary uses a deterministic sample of five CWEs that are covered by both
the template catalog and the terrain-rule detectors:

- `CWE-79`  — Reflected XSS
- `CWE-89`  — SQL injection
- `CWE-22`  — Path traversal
- `CWE-532` — Sensitive info in logs
- `CWE-798` — Hardcoded credentials

Override with `workflow_dispatch` input `cwe_ids` or env `CWE_IDS`
(comma-separated). Long-term, the list will be re-derived from
`powderfinger cwe-coverage --format json` ∩ terrain rules.

## Enabling AZURE_CREDENTIALS

Create a service principal scoped to a dedicated canary subscription and save
the JSON as the `AZURE_CREDENTIALS` repo secret:

```bash
az ad sp create-for-rbac \
  --name pf-canary \
  --role Contributor \
  --scopes "/subscriptions/<SUB_ID>" \
  --sdk-auth
# paste the JSON blob into: Settings → Secrets and variables → Actions → AZURE_CREDENTIALS
```

Requirements:
- `Contributor` (or a custom role that grants create/read/delete on the
  resource types used by the canary templates).
- A **dedicated** subscription or tenant — resources are created and destroyed
  under `rg-canary-<cwe>` every night.

## Expected runtime and cost

- **Runtime:** ~20–40 min per run on `ubuntu-latest`. Most of the time is
  `terraform apply`/`destroy`; the investigator step is <2 min per CWE.
- **Cost:** ≪ $1 per run. Resources live ~3–5 min and are destroyed by the
  `trap EXIT` in `scripts/canary.sh` even when an assertion fails.
- **Cleanup:** teardown is idempotent — re-running the job will not leak
  resources from a previous run that exited cleanly. If a run is cancelled
  hard (e.g. runner OOM), the next run will not touch the old RG; delete
  `rg-canary-<cwe>` manually or via `az group delete -n rg-canary-<cwe> -y`.

## Local dry-run

No Azure credentials needed. The dry-run test is what CI runs in the
`canary-dry-run` job of `ci.yml`:

```bash
bash scripts/canary_test.sh --dry-run
```

This exercises the full control flow (trap, summary, CWE iteration,
`CWE_IDS` override, argument parsing) without calling `terraform`,
`powderfinger`, or Azure.

## Failure modes

| Symptom                                            | Meaning                                         | Action                                                |
| -------------------------------------------------- | ----------------------------------------------- | ----------------------------------------------------- |
| `✗ MISSED DETECTION`                               | investigator didn't flag a deployed CWE         | Open bug — this is the regression the canary exists for |
| `destroy failed for <cwe>`                         | terraform destroy didn't converge               | Check `canary-out/teardown.log`; may need manual RG delete |
| Job skipped with "AZURE_CREDENTIALS secret missing"| Preflight gate                                  | Add the secret (see above)                            |
| `terraform not on PATH`                            | Runner bootstrap failed                         | Retry run                                             |
