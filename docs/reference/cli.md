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

Resolve a natural language attack scenario to CWEs and generate templates.

```
powderfinger scenario <DESCRIPTION> [OPTIONS]
```

**Arguments:**

- `DESCRIPTION` — Natural language attack description

**Options:**

- `-o, --output-dir <DIR>` — Output directory (default: `./deploy`)
- `-a, --action <ACTION>` — Action: `resolve` (default) or `generate`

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

**Run Options:**

- `-p, --pattern <PATTERN>` — Workflow pattern (default: `pipeline`)
- `-s, --subscription <ID>` — Filter to specific subscription
- `-o, --output-dir <DIR>` — Output directory (default: `./investigate`)
- `--azure-config-dir <DIR>` — Azure CLI config directory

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
