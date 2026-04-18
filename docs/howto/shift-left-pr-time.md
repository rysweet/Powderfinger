# Shift-Left at PR Time: Scan Terraform Plans

`powderfinger scan-plan` runs Powderfinger's static scanner against a
Terraform plan **before** any infrastructure is created. It reuses the same
rules that power live-tenant investigation (`pf-investigate`), so a CWE that
would be flagged on a deployed Azure resource is also flagged on the planned
resource that would create it.

This is the **PR-time / IaC-time** half of the shift-left strategy: catch
weaknesses while they are still a diff in a pull request, not after they have
been provisioned.

## When to use it

- In a pull-request CI job, after `terraform plan -out=plan.out`.
- Locally, before `terraform apply`, to preview which Powderfinger rules would
  fire against the resources you are about to create.
- As a pre-merge gate that fails the build when a finding meets or exceeds a
  configured severity threshold.

## Synopsis

```bash
powderfinger scan-plan <PLAN_JSON> [--format text|json|sarif|github-pr-comment]
                                   [--fail-on low|medium|high|critical]
                                   [--output <FILE>]
```

`<PLAN_JSON>` is the file produced by:

```bash
terraform plan -out=plan.out
terraform show -json plan.out > plan.json
```

### Options

| Flag                     | Default | Description                                                                                              |
| ------------------------ | ------- | -------------------------------------------------------------------------------------------------------- |
| `--format <FORMAT>`      | `text`  | Output format. One of `text`, `json`, `sarif`, `github-pr-comment`.                                      |
| `--fail-on <SEVERITY>`   | `high`  | Minimum severity that causes a non-zero exit. One of `low`, `medium`, `high`, `critical`.                |
| `--output <FILE>`, `-o`  | stdout  | Write the formatted report to a file instead of stdout. Required for `sarif` uploads in most CI systems. |

### Exit codes

| Code | Meaning                                                                            |
| ---- | ---------------------------------------------------------------------------------- |
| `0`  | Plan scanned successfully and no finding meets or exceeds `--fail-on`.             |
| `1`  | Operational error (file not found, malformed JSON, unsupported plan version, …).   |
| `2`  | Scan completed but at least one finding meets or exceeds `--fail-on`.              |

The split between `1` and `2` lets CI distinguish "scanner broke" from
"scanner found something."

## What gets scanned

`scan-plan` walks `resource_changes[]` from the Terraform plan JSON and
includes every resource whose `change.actions` contains `create` or `update`.
A `replace` (`["delete", "create"]`) is treated as a create. `no-op`,
`delete`, and `read` changes are skipped — they do not produce new
infrastructure.

For each included change, `change.after` is normalized into the
`AzureResource` intermediate representation that `pf-investigate` already uses
for live ARM resources:

- Snake-case Terraform property names are converted to ARM camelCase
  (`min_tls_version` → `minTlsVersion`).
- A small alias table handles cases where the Terraform property name diverges
  from the ARM contract (for example
  `enable_https_traffic_only` → `supportsHttpsTrafficOnly`). The alias pass
  runs **after** snake→camel, so when authoring rules you can match either the
  post-camel Terraform key (`enableHttpsTrafficOnly`) or the ARM key
  (`supportsHttpsTrafficOnly`) — both shapes are present.
- The original Terraform keys are preserved alongside the camelCase keys so
  rules that match either shape continue to work.

The scanner then runs **unchanged**: every rule that fires against a deployed
resource will fire against the planned resource that would create it.

## Output formats

### `text` (default)

Human-readable summary suitable for local runs and CI logs:

```
powderfinger scan-plan — 3 findings (1 critical, 2 high)

[CRITICAL] CWE-798  azurerm_linux_web_app.api
  Hardcoded credential in app_settings: ADMIN_PASSWORD = "Hunter2!"
  Remediation: load secrets from Key Vault references.

[HIGH]     CWE-89   azurerm_mssql_server.primary
  SQL Server has no vulnerability assessment configured.
  Remediation: attach azurerm_mssql_server_vulnerability_assessment.

[HIGH]     CWE-311  azurerm_storage_account.logs
  min_tls_version = "TLS1_0" — weak transport encryption.
  Remediation: set min_tls_version = "TLS1_2".
```

### `json`

Machine-readable findings list. Stable schema. Useful for piping into custom
gates or dashboards:

```json
{
  "summary": { "total": 3, "critical": 1, "high": 2, "medium": 0, "low": 0 },
  "findings": [
    {
      "cwe": "CWE-798",
      "severity": "critical",
      "resource_address": "azurerm_linux_web_app.api",
      "resource_type": "azurerm_linux_web_app",
      "title": "Hardcoded credential in app_settings",
      "evidence": "ADMIN_PASSWORD = \"Hunter2!\"",
      "remediation": "Load secrets from Key Vault references.",
      "rule_id": "tf.creds.literal-password"
    }
  ]
}
```

### `sarif`

SARIF 2.1.0 — the format GitHub Code Scanning expects. Produced by the same
serializer `pf-investigate` uses, with each finding mapped to a SARIF `result`
and each rule to a `reportingDescriptor`. Validate locally with any SARIF
linter; Powderfinger's own test suite validates the output against the
vendored SARIF 2.1.0 schema.

```bash
powderfinger scan-plan plan.json --format sarif -o powderfinger.sarif
```

Each `rules[]` entry is fully enriched so findings render correctly in the
GitHub Code-Scanning UI without further transformation:

| SARIF field                       | Source                                                   |
| --------------------------------- | -------------------------------------------------------- |
| `helpUri`                         | `https://cwe.mitre.org/data/definitions/<NNN>.html`      |
| `help.text`                       | finding description + per-finding remediation            |
| `help.markdown`                   | per-finding remediation **plus** catalog mitigations from `pf-cwe` and a References section |
| `properties.security-severity`    | CVSS-style 0-10 score derived from `Severity` (Critical→9.5, High→7.5, Medium→5.0, Low→2.0) |
| `properties.tags`                 | `["security", "category:<cwe-category>", "mitre:<technique-id>", …]` |

Upload via the standard GitHub Action:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: powderfinger.sarif
```

### `github-pr-comment`

Markdown body designed to be posted as a PR review comment with `gh pr
comment`. Begins with a one-line summary, followed by a sortable table:

```markdown
**Powderfinger scan-plan** — 3 findings (1 critical, 2 high).
Threshold `--fail-on high` exceeded.

| Severity | CWE     | Resource                       | Title                                | Evidence                              | Remediation                              |
| -------- | ------- | ------------------------------ | ------------------------------------ | ------------------------------------- | ---------------------------------------- |
| critical | CWE-798 | `azurerm_linux_web_app.api`    | Hardcoded credential in app_settings | `ADMIN_PASSWORD = "Hunter2!"`         | Load secrets from Key Vault references.  |
| high     | CWE-89  | `azurerm_mssql_server.primary` | No vulnerability assessment          | missing `vulnerability_assessment`    | Attach `azurerm_mssql_server_vulnera…`   |
| high     | CWE-311 | `azurerm_storage_account.logs` | Weak TLS                             | `min_tls_version = "TLS1_0"`          | Set `min_tls_version = "TLS1_2"`.        |
```

Post it from CI:

```bash
powderfinger scan-plan plan.json --format github-pr-comment -o pr-comment.md
gh pr comment "$PR_NUMBER" --body-file pr-comment.md
```

## Local quickstart

```bash
# 1. Produce a plan JSON from your Terraform.
terraform init
terraform plan -out=plan.out
terraform show -json plan.out > plan.json

# 2. Scan it.
powderfinger scan-plan plan.json

# 3. Gate on severity (exit 2 if any finding is high or critical).
powderfinger scan-plan plan.json --fail-on high
echo $?
```

Try the bundled fixtures to see the full matrix of formats and CWEs without
running Terraform:

```bash
# CWE-89 — should detect and exit 2 with --fail-on high.
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/sqli-plan.json --fail-on high

# CWE-311 — weak TLS on a storage account (High; exits 2 under default --fail-on high).
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/missing-encryption-plan.json

# CWE-798 — hardcoded credential.
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/hardcoded-creds-plan.json --format sarif

# Clean baseline — exits 0 with no findings.
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/clean-plan.json
```

## CI integration (GitHub Actions)

A ready-to-copy workflow ships at
[`.github/workflows/example-pf-scan-plan.yml.example`](https://github.com/cloud-ecosystem-security/Powderfinger/blob/main/.github/workflows/example-pf-scan-plan.yml.example).
It is intentionally distributed with a `.example` suffix so GitHub does not
auto-enable it in this repo. Copy it into your own repo as
`.github/workflows/pf-scan-plan.yml` to enable it.

The template:

1. Checks out the PR.
2. Installs Terraform and the `powderfinger` CLI.
3. Runs `terraform init` and `terraform plan -out=plan.out`.
4. Renders `plan.json` with `terraform show -json`.
5. Runs `powderfinger scan-plan plan.json --format sarif -o powderfinger.sarif`.
6. Uploads the SARIF via `github/codeql-action/upload-sarif@v3` for Code
   Scanning.
7. Renders a second pass with `--format github-pr-comment` and posts it via
   `gh pr comment`.
8. Re-runs with `--fail-on high` so the job fails the PR if any high or
   critical finding is present.

Required permissions in the workflow:

```yaml
permissions:
  contents: read
  pull-requests: write   # for gh pr comment
  security-events: write # for upload-sarif
```

### Tuning the gate

Most teams start with `--fail-on critical` and tighten over time:

| Stage         | Recommended `--fail-on` | Behavior                              |
| ------------- | ----------------------- | ------------------------------------- |
| Onboarding    | `critical`              | Only block on critical findings.      |
| Steady state  | `high` (default)        | Block on high or critical.            |
| Hardened      | `medium`                | Block on medium and above.            |
| Experimental  | `low`                   | Block on anything the scanner emits.  |

## How it relates to live investigation

`scan-plan` and `pf investigate` share **the same rules**:

- **`pf investigate`** scans live Azure resources via ARM and runs agentic
  workflows. Used after deployment, on a real tenant.
- **`scan-plan`** scans the planned resources from a Terraform plan. Used
  before deployment, in a PR.

A finding that would surface against a live resource will surface against the
planned resource that would create it. The two commands are complementary:
shift-left at PR time with `scan-plan`, then continuously verify with
`investigate`.

## Limitations

- Only resources with a `create` or `update` action are scanned. `delete` and
  `no-op` are not.
- Properties resolved at apply-time (`(known after apply)`) are absent from
  `change.after` and cannot be evaluated. Rules that depend on such properties
  will not fire at plan time. Concrete example: a storage account whose `name`
  is computed from a `random_id` resource cannot be matched by name-based
  rules — the name does not exist until apply.
- Cross-resource correlation (for example, "this storage account is used by
  that web app") is intentionally **not** performed at plan time — that is the
  job of live investigation.
- The `github-pr-comment` table is capped at **50 findings**; if more are
  produced the table is truncated with a `… N more findings (see SARIF
  artifact)` footer to stay under GitHub's 65 KB comment limit. Always upload
  the SARIF alongside the PR comment so nothing is lost.
- Tested against Terraform plan format `1.0`–`1.2` (Terraform ≥ 0.12). Newer
  formats are best-effort and emit a warning on stderr if the
  `format_version` is unrecognized.
- Provider coverage matches the existing scanner: Azure (`azurerm_*`) is
  primary. Non-Azure providers are best-effort and rule-dependent.

## See also

- [Investigate a Tenant](investigate-tenant.md) — the live-tenant counterpart.
- [Authoring New Rules](authoring-rules.md) — rules added here automatically
  apply to `scan-plan`.
- [CI Troubleshooting](ci-troubleshooting.md) — common CI integration issues.
- [CLI reference](../reference/cli.md) — full flag listing.
