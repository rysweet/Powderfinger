# CLI Reference

Complete reference for the `powderfinger` command-line interface.

## Global Options

```
--otel-endpoint <URL>    OTEL collector endpoint (e.g., http://localhost:4317)
-h, --help               Print help
-V, --version            Print version
```

## Commands

### analyze

Analyze a CWE or weakness description.

```
powderfinger analyze <INPUT>
```

**Arguments:**

- `INPUT` — CWE ID (e.g., `CWE-79`) or description text

---

### generate

Generate a Terraform template for a single CWE.

```
powderfinger generate <CWE_ID>
```

**Arguments:**

- `CWE_ID` — CWE identifier (e.g., `CWE-79`)

---

### compose

Compose multiple CWEs into a killchain template.

```
powderfinger compose <CWE_IDS>...
```

**Arguments:**

- `CWE_IDS` — One or more CWE identifiers

---

### deploy

Deploy a killchain to Azure.

```
powderfinger deploy [OPTIONS] <CWE_IDS>...
```

**Arguments:**

- `CWE_IDS` — One or more CWE identifiers

**Options:**

- `-o, --output-dir <DIR>` — Output directory (default: `./deploy`)
- `--apply` — Actually run `terraform apply` (default: validate only)

---

### pipeline

Generate a reference killchain pipeline.

```
powderfinger pipeline <NAME> [OPTIONS]
```

**Arguments:**

- `NAME` — Pipeline name (`nationfirst`, `ridgeline`, or `all`)

**Options:**

- `-o, --output-dir <DIR>` — Output directory (default: `./deploy`)

---

### scenario

Deploy a pre-built or installed scenario **pack**, resolve a natural-language
attack description into CWEs + Terraform, or manage third-party packs.

```
powderfinger scenario <SUBCOMMAND>
```

**Subcommands:**

| Subcommand                       | Description                                                    |
|----------------------------------|----------------------------------------------------------------|
| `run <DESCRIPTION>`              | Resolve a description or pack name and generate templates      |
| `list`                           | List built-in + installed external packs                       |
| `install <URL\|PATH>`            | Install a pack YAML from URL or path into `~/.powderfinger/packs/` |
| `uninstall <NAME>`               | Remove an installed external pack                              |
| `info <NAME>`                    | Print full metadata for a pack                                 |

**`run` options:**

- `-o, --output-dir <DIR>` — Output directory (default: `./deploy`).
- `-a, --action <ACTION>` — For NL mode: `resolve` (default), `generate`, or `deploy`.

`run`'s positional argument accepts either a pre-built pack name
(`owasp-top10`, `nist-800-53`, `cis-benchmarks`), an installed external pack
name, or a free-form attack description.

**Pre-built packs:**

| Pack | CWEs | Purpose |
|------|------|---------|
| `owasp-top10` | 16 | OWASP Top 10 (2021) |
| `nist-800-53` | 7  | NIST 800-53 control-failure CWEs |
| `cis-benchmarks` | 7 | CIS Azure Benchmark misconfigurations |

When a pack name is passed to `run`, the command writes one Terraform subdir
per CWE under `<output-dir>/<pack>/<cwe-id>/`.

**External packs:**

Community packs live in `~/.powderfinger/packs/*.yaml` and are merged at
startup. See [`scenario-pack-schema.md`](./scenario-pack-schema.md) for the
required YAML schema and [`../howto/install-scenario-pack.md`](../howto/install-scenario-pack.md)
for an install walkthrough.

Example:

```
powderfinger scenario install ./examples/packs/attack-emulation-apt29.yaml
powderfinger scenario info attack-emulation-apt29
powderfinger scenario run attack-emulation-apt29
powderfinger scenario uninstall attack-emulation-apt29
```

---

### gym

Detection evaluation gym with 15 progressive levels.

```
powderfinger gym <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `level <N>` | Run a specific gym level (1–15) |
| `all [--max N]` | Run all levels up to N (default: 15) |
| `secret-chain` | Evaluate secret chain detection |
| `negatives` | Run hardened negative test cases |
| `benchmark` | Run full benchmark suite |
| `improve` | Run improvement analysis |
| `external` | Evaluate external corpus |
| `apply` | Apply improvement proposals |

---

### investigate

Investigate an Azure tenant for cloud weaknesses.

```
powderfinger investigate <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `run <TENANT_ID>` | Run investigation |
| `patterns` | List available patterns |
| `history` | List saved investigation snapshots |
| `compare <BASELINE> <CURRENT>` | Compare two snapshots (or use `latest`) |

**Run Options:**

- `-p, --pattern <PATTERN>` — Workflow pattern (default: `pipeline`; see `investigate patterns`)
- `-s, --subscription <ID>` — Filter to specific subscription
- `-o, --output-dir <DIR>` — Output directory (default: `./investigate`)
- `--azure-config-dir <DIR>` — Azure CLI config directory (e.g. `~/.azure-cybergym11`)
- `--stream` — Stream findings to stdout as they are discovered
- `--format <FMT>` — Emit a single formatted report instead of the multi-file bundle. One of `text`, `json`, `sarif`, `html`.
- `-O, --output <FILE>` — Destination file for `--format` (use `-` for stdout)
- `-g, --resource-group <RG>` — Limit enumeration to one or more resource groups (repeatable)

**Report formats:**

- `sarif` — SARIF 2.1.0 for IDE/CI consumption (VS Code SARIF viewer, GitHub code scanning)
- `html` — Self-contained HTML dashboard for human review
- `json` / `text` — Machine-readable JSON or the default text summary

**MITRE ATT&CK enrichment** (`sarif` and `html`):

Both `sarif` and `html` outputs annotate each finding with its MITRE ATT&CK
techniques and tactics, resolved from the CWE → technique mapping in the
embedded `pf-cwe` catalog and a curated technique → tactic lookup.

- In SARIF, each result carries:

  ```json
  "properties": {
    "severity": "critical",
    "attack": {
      "techniques": ["T1190"],
      "tactics": ["Initial Access"]
    }
  }
  ```

  Sub-techniques (e.g. `T1078.001`) are preserved as-is and their tactics
  are inherited from the parent technique. Unmapped CWEs simply omit the
  `attack` property.

- In HTML, the top-level **Findings** table has an `ATT&CK` column whose
  technique IDs link to the corresponding `https://attack.mitre.org/techniques/`
  page (including sub-technique anchors), with tactic names shown underneath.

Example:

```
powderfinger investigate run 3cd87a41-... \
  -g rg-pftest-001 --format sarif -O findings.sarif
```

---

### remediate

`remediate` is a command group. Subcommands:

- `remediate run <RUN_ID>` — apply Terraform remediation templates to a prior run and re-scan to verify weaknesses are closed.
- `remediate stats [--cwe CWE-XXX] [--format table|json]` — summarise success rates per CWE and template from the history DB.
- `remediate propose <CWE-ID> [--output PATH] [--edit]` — draft a new `remediation.tf` template for a CWE that has no coverage, using the 3 most-similar covered CWEs as exemplars.

```
powderfinger remediate run <RUN_ID> [OPTIONS]
powderfinger remediate stats [--cwe CWE-XXX] [--format table|json] [--db PATH]
powderfinger remediate propose <CWE-ID> [--output PATH] [--edit]
```

**`run` arguments:**

- `RUN_ID` — Alphanumeric-plus-hyphen run identifier; must match the suffix of a directory under `--output-dir` (e.g. `abc123` matches `./output/CWE-532-abc123/`).

**`run` options:**

- `--output-dir <DIR>` — Parent directory containing the run subdirectory (default: `./output`).
- `--subscription <ID>` — Azure subscription ID; exported as `ARM_SUBSCRIPTION_ID` before `terraform apply`.
- `--json` — Emit the `RemediationReport` as JSON on stdout instead of a human table.

**Behavior of `run`:**

1. Discovers the run directory whose name ends with `-<RUN_ID>` and derives the CWE/chain ID.
2. Loads findings from `findings.json`, falling back to `investigation-report.json`, then to re-scanning the directory with `pf-investigate`.
3. For each finding, asks `pf_workflow::remediation::plan_remediation` for an HCL fix snippet and concatenates the snippets into `<run_dir>/remediation.tf`.
4. If the `terraform` CLI is available on `PATH`, runs `terraform init && terraform apply -auto-approve` inside the run directory and re-invokes the scanner for an authoritative `after` set.
5. If `terraform` is missing or apply fails, falls back to a synthetic `after` set (a finding is considered fixed iff it has a non-empty `terraform_fix`). The command still exits `0`.
6. Prints a `RemediationReport` containing `before_count`, `after_count`, `fixed_cwes`, `remaining_cwes`, `templates_without_coverage`, `terraform_applied`, and `rescanned_live`.
7. Appends a row to the SQLite history DB at `~/.powderfinger/remediation-history.db` and stores the applied HCL (deduplicated by SHA-256 hash). History-write failures are non-fatal (logged as warnings).

**Exit codes:** `0` success (including fallback), `2` invalid `run_id`, `3` run directory not found, `4` findings could not be loaded *and* the scanner re-run fallback also failed, `5` I/O or serialization error.

See the [Remediation Verification Loop](../howto/remediation-verify.md) and [Remediation Learning](../howto/remediation-learning.md) how-tos for examples.

---

### improve

Self-improvement loop for agent prompts.

```
powderfinger improve <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `run --target <LEVEL>` | Run a single improvement cycle |
| `climb --target <LEVEL>` | Continuously climb until target D-level |
| `history` | Show climb history |

---

### owasp

OWASP Benchmark integration.

```
powderfinger owasp <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `coverage` | Show CWE coverage statistics |
| `stats` | Benchmark statistics |
| `generate <CATEGORY>` | Generate templates for OWASP category |
| `list` | List all benchmark test cases |
| `top10` | Show OWASP Top 10:2025 coverage |
| `deploy` | Deploy OWASP test cases |
| `benchmark <QUERY>` | Query OWASP Benchmark v1.2 test cases by CWE, category, or `all` |

---

### recipe

Run YAML recipe workflows.

```
powderfinger recipe <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `list` | List available recipes |
| `show <NAME>` | Show recipe contents |
| `run <NAME>` | Execute a recipe |

---

### validate

Validate generated Terraform templates.

```
powderfinger validate [DIR] [OPTIONS]
```

**Arguments:**

- `DIR` — Directory to validate (default: `./deploy`)

**Options:**

- `--all` — Validate all subdirectories

---

### report

Reporting tools for SARIF findings.

```
powderfinger report <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `dashboard <SARIF>` | Generate an interactive HTML dashboard from a SARIF file |
| `compliance <SARIF>` | Generate a compliance-mapped report from a SARIF file |

#### report dashboard

Generate a self-contained HTML dashboard from a SARIF 2.1.0 findings file.
The output is a single HTML page with embedded JavaScript that includes:

- Severity summary cards (error / warning / note counts)
- Doughnut chart of severity distribution (Chart.js)
- Filterable, sortable findings table with CWE drill-down
- Resource-type heatmap bar chart

```
powderfinger report dashboard <SARIF> [OPTIONS]
```

**Arguments:**

- `SARIF` — Path to a SARIF 2.1.0 JSON file (e.g., `findings.sarif`)

**Options:**

- `-o, --output <FILE>` — Output HTML file path (default: `dashboard.html`)
- `--open` — Open the generated file in the default browser

**Example:**

```
powderfinger investigate run <TENANT_ID> --format sarif -O findings.sarif
powderfinger report dashboard findings.sarif -o report.html --open
```

---

#### report compliance

Generate a compliance-mapped report from a SARIF 2.1.0 findings file. Maps
each finding's CWE to controls in CIS Azure Benchmark, NIST 800-53, and
SOC 2, then produces a compliance posture view.

```
powderfinger report compliance <SARIF> [OPTIONS]
```

**Arguments:**

- `SARIF` — Path to a SARIF 2.1.0 JSON file (e.g., `findings.sarif`)

**Options:**

- `-o, --output <FILE>` — Output file path (default: `compliance.html`)
- `--open` — Open the generated file in the default browser
- `--format <FMT>` — Output format: `html` (default) or `json` *(planned)*
- `--framework <NAME>` — Filter to a single framework *(planned)*

**Example:**

```
powderfinger investigate run <TENANT_ID> --format sarif -O findings.sarif
powderfinger report compliance findings.sarif -o compliance.html --open
```

See the [Compliance Reporting how-to](../howto/compliance-reporting.md) for
end-to-end workflows and the [Compliance Mapping concept](../concepts/compliance-mapping.md)
for the data model.

### dashboard

OTEL observability dashboard management.

```
powderfinger dashboard <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `up` | Start Jaeger + OTEL collector |
| `down` | Stop the dashboard |
| `status` | Show dashboard status |

---

### flashcard

Flashcard template library.

```
powderfinger flashcard <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `generate` | Generate flashcard templates |
| `stats` | Show library statistics |

---

### library

Killchain library templates.

```
powderfinger library <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `list` | List available library templates |
| `deploy` | Deploy a library template |

---

### watch

Continuous validation loop — re-run investigation on a schedule, snapshot results, and produce delta reports showing new findings, resolved findings, and regressions.

```
powderfinger watch <TENANT_ID> [OPTIONS]
```

**Arguments:**

- `TENANT_ID` — Azure tenant ID to investigate

**Options:**

- `-p, --pattern <PATTERN>` — Investigation pattern (default: `pipeline`)
- `-s, --subscription <ID>` — Azure subscription filter
- `-i, --interval <SECS>` — Interval between runs in seconds (default: `3600`)
- `--snapshot-dir <DIR>` — Directory to store validation snapshots (default: `./watch-snapshots`)
- `--max-snapshots <N>` — Maximum snapshots to retain; 0 = unlimited (default: `100`)
- `--once` — Run once and exit (useful in CI)
- `--demo` — Use fabricated sample resources (demo/CI only)

**Behavior:**

1. Runs `powderfinger investigate run <TENANT_ID>` with the configured pattern.
2. Saves the result as a JSON snapshot in `--snapshot-dir`.
3. If a previous snapshot exists, diffs the two runs and prints a delta report:
   - **New findings** — present in current run but not the baseline.
   - **Resolved findings** — present in baseline but not the current run.
   - **Regressions** — findings that were previously resolved but reappeared.
   - **Unchanged** — count of findings present in both runs.
4. Prunes old snapshots beyond `--max-snapshots`.
5. Sleeps for `--interval` seconds and repeats (unless `--once`).

**Examples:**

```bash
# Run continuously every 30 minutes
powderfinger watch 3cd87a41-... --interval 1800

# Single run for CI gating
powderfinger watch 3cd87a41-... --once --pattern swarm

# Demo mode (no Azure credentials needed)
powderfinger watch demo-tenant --demo --once
```

---

### explore

Interactive terminal browser for the CWE catalog. Pick a category, drill into specific CWEs, inspect their metadata, and optionally deploy a Terraform template — without leaving the terminal.

```
powderfinger explore
```

**Navigation:**

1. Top-level menu: weakness families (Injection, Auth, Crypto, ...) plus curated sets (OWASP Top 10, MITRE Top 25).
2. CWE list: filter-as-you-type; shows severity and whether a terrain rule exists.
3. Detail view: CWE description, ATT&CK mapping, Azure resource plan summary.
4. Action menu: generate Terraform, add to a composition, or go back.

Requires an interactive terminal. Powered by `dialoguer` — arrow keys + Enter.

---

### report

Reports and visualizations.

```
powderfinger report <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `attack-paths <CWE_IDS>...` | Render an attack path graph from a killchain of CWE IDs |

#### attack-paths

Build a killchain from the given CWEs and render it as a scored attack path
graph showing exploitable paths from internet-exposed entry points to
high-value resources. Each node carries an `exploitability_score` (0–10)
derived from CWE severity and reachability within the chain.

```
powderfinger report attack-paths <CWE_IDS>... [OPTIONS]
```

**Arguments:**

- `CWE_IDS` — One or more CWE identifiers (e.g., `CWE-532 CWE-522 CWE-269`)

**Options:**

- `-f, --format <FMT>` — Output format: `mermaid` (default), `dot`, or `json`

**Formats:**

- `mermaid` — Markdown-fenced Mermaid `graph LR` diagram with score annotations
- `dot` — GraphViz DOT with colour-coded nodes (red=entry, gold=high-value, orange=exploit step)
- `json` — Full `AttackGraph` struct as pretty-printed JSON

A summary is printed to stderr: graph name, node/edge counts, overall risk
score, and the critical path sorted by exploitability.

Example:

```
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot | dot -Tpng -o graph.png
```

---

### cwe-coverage

Print a coverage report across the four Powderfinger tiers (catalog, terrain, scanner, agent) for every CWE.

```
powderfinger cwe-coverage [OPTIONS]
```

**Options:**

- `-f, --format <FMT>` — `table` (default, coloured summary) or `json` (machine-readable)

Useful for auditing gaps between catalog, terraform-deployable CWEs, and statically-detectable CWEs.

---
