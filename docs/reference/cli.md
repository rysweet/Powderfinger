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
powderfinger generate <CWE_ID> [OPTIONS]
```

**Arguments:**

- `CWE_ID` — CWE identifier (e.g., `CWE-79`)

**Options:**

- `--provider <PROVIDER>` — Target cloud: `azure` (default), `aws`, `gcp`

---

### compose

Compose multiple CWEs into a killchain template.

```
powderfinger compose <CWE_IDS>... [OPTIONS]
```

**Arguments:**

- `CWE_IDS` — One or more CWE identifiers

**Options:**

- `--provider <PROVIDER>` — Target cloud: `azure` (default), `aws`, `gcp`

---

### deploy

Deploy a killchain to a cloud provider.

```
powderfinger deploy [OPTIONS] <CWE_IDS>...
```

**Arguments:**

- `CWE_IDS` — One or more CWE identifiers

**Options:**

- `-o, --output-dir <DIR>` — Output directory (default: `./deploy`)
- `--apply` — Actually run `terraform apply` (default: validate only)
- `--provider <PROVIDER>` — Target cloud: `azure` (default), `aws`, `gcp`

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
- `-s, --subscription <ID>` — Filter to specific subscription (Azure) or account (AWS)
- `-o, --output-dir <DIR>` — Output directory (default: `./investigate`)
- `--provider <PROVIDER>` — Target cloud: `azure` (default), `aws`, `gcp`
- `--azure-config-dir <DIR>` — Azure CLI config directory (e.g. `~/.azure-cybergym11`)
- `--stream` — Stream findings to stdout as they are discovered
- `--format <FMT>` — Emit a single formatted report instead of the multi-file bundle. One of `text`, `json`, `sarif`, `html`.
- `--compliance <FW>` — Annotate SARIF/HTML output with compliance controls (`nist-800-53`, `cis-azure`, `pci-dss`, `soc2`)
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

### graph

Attack path graph generation and analysis.

```
powderfinger graph <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `render <CWE_IDS>...` | Render an attack graph from CWEs |
| `paths <CWE_IDS>...` | Compute critical attack paths |
| `validate <CWE_IDS>...` | Validate graph (cycles, limits) |

**Render options:**

- `--format <FMT>` — `mermaid` (default), `dot`, `json`
- `--from-findings <DIR>` — Build graph from investigation findings instead of CWE IDs
- `--html` — Wrap Mermaid output in standalone HTML page
- `-o, --output <FILE>` — Output file (default: stdout)

**Paths options:**

- `--max-paths <N>` — Maximum paths to return (default: 10)
- `--from-findings <DIR>` — Build from investigation findings

**Safety limits:** Max 1,000 nodes, 5,000 edges, DFS depth 100, visited set 10,000.

See [How to Visualize Attack Graphs](../howto/attack-graphs.md) for usage examples.

---

### findings

SARIF findings dashboard — import, view, and trend investigation results.

```
powderfinger findings <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `import <FILES>...` | Import SARIF files into the findings database |
| `serve` | Start the local web dashboard |

**Import options:**

- `--label <TEXT>` — Human-readable label for this scan
- `--db <PATH>` — Database path (default: `~/.powderfinger/findings.db`)

**Serve options:**

- `--port <PORT>` — Listen port (default: 8480)
- `--token <TOKEN>` — Require Bearer token for API access
- `--db <PATH>` — Database path (default: `~/.powderfinger/findings.db`)

The dashboard binds to `127.0.0.1` only (not configurable — security requirement).

See [How to Use the Findings Dashboard](../howto/sarif-dashboard.md) and
[Dashboard API Reference](dashboard-api.md) for details.

---

### compliance

Compliance framework mapping and reports.

```
powderfinger compliance <SUBCOMMAND>
```

**Subcommands:**

| Subcommand | Description |
|------------|-------------|
| `report <DIR>` | Generate a compliance report from investigation findings |
| `list` | List available control mappings |
| `coverage` | Show framework coverage statistics |

**Report options:**

- `--framework <FW>` — `nist-800-53`, `cis-azure`, `pci-dss`, `soc2` (default: all)
- `--format <FMT>` — `table` (default) or `json`
- `-o, --output <FILE>` — Output file (default: stdout)

See [How to Generate Compliance Reports](../howto/compliance-reports.md) and
[Compliance Framework Reference](compliance-frameworks.md) for details.

---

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

### cwe-coverage

Print a coverage report across the four Powderfinger tiers (catalog, terrain, scanner, agent) for every CWE.

```
powderfinger cwe-coverage [OPTIONS]
```

**Options:**

- `-f, --format <FMT>` — `table` (default, coloured summary) or `json` (machine-readable)

Useful for auditing gaps between catalog, terraform-deployable CWEs, and statically-detectable CWEs.

---
