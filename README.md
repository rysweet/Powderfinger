# Powderfinger

> Deploy vulnerable infrastructure to test your defenses. Then investigate real tenants to find the same weaknesses.

[![CI](https://github.com/rysweet/Powderfinger/actions/workflows/ci.yml/badge.svg)](https://github.com/rysweet/Powderfinger/actions/workflows/ci.yml) [![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://rysweet.github.io/Powderfinger/) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/rysweet/Powderfinger/blob/main/LICENSE)

## What is Powderfinger?

Powderfinger is a multiagent Rust system with **three complementary aspects** that share a common CWE knowledge graph (959 CWEs — the full MITRE Research Concepts list):

### 🔴 Weakness Deployment — "Make it vulnerable"

Given a CWE, OWASP category, or plain-English attack description, Powderfinger generates and deploys intentionally vulnerable Azure infrastructure so you can test whether your security stack detects it.

`CWE-89 → terrain plan → Terraform template → Azure deployment → exploit validation`

### 🔵 Weakness Investigation — "Find what's already wrong"

Given an Azure or AWS tenant, Powderfinger runs agents and a multi-CWE static scanner to discover cloud weaknesses, map attack paths, generate remediation plans, and dispatch investigations from live activity-log events.

`Azure tenant → static scan + agent investigation → findings → remediation → verification`

### 🟢 Shift-Left — "Catch it before it ships"

The same scanner runs at PR time against `terraform plan` JSON (`scan-plan`) and at deploy time as a webhook that publishes findings to Microsoft Defender for Cloud (`serve`). See [Shift-Left at PR Time](#shift-left-at-pr-time-scan-plan) and [Deploy-Time Shift-Left](#deploy-time-shift-left-preview) below.

`terraform plan → scan-plan → SARIF / GitHub PR comment → CI gate`
`Event Grid event → serve → ARM fetch → scanner → Defender for Cloud assessment`

### The Loop

The halves connect: deploy a known weakness → investigate to confirm detection → score via the gym → improve agents → repeat. Shift-left wraps both ends: PR-time `scan-plan` keeps the loop honest in CI; deploy-time `serve` watches for drift in production.

```mermaid
graph LR
    subgraph RED["🔴 Weakness Deployment"]
        CWE[CWE / OWASP / Description] --> Plan[Terrain Planner]
        Plan --> TF[Terraform Generator]
        TF --> Deploy[Azure Deployer]
        Deploy --> Validate[Exploit Validator]
    end

    subgraph BLUE["🔵 Weakness Investigation"]
        Tenant[Azure / AWS Tenant] --> Scanner[Static Scanner<br/>230+ CWEs, 24 domains]
        Tenant --> Agents[Investigation Agents<br/>7 workflow patterns]
        Scanner --> Merge[Finding Merger]
        Agents --> Merge
        Merge --> Chains[Killchain Correlator]
        Merge --> Remediate[Remediation Planner]
    end

    subgraph GYM["⚖️ Detection Gym"]
        D1["D1-D5: Offline"]
        D6["D6-D10: Reference Scenarios"]
        D13["D13-D15: Investigation Quality"]
        Improve[Self-Improvement Loop]
    end

    Validate --> D1
    Merge --> D13
    Improve -->|better prompts| Agents
```

---

## Installation

Three supported install methods. Each produces a `powderfinger` binary on your
`$PATH`. Terraform and Azure CLI are runtime dependencies for deploy /
investigate; the container image bundles them.

### 1. `cargo install` (from source)

Requires a stable Rust toolchain (`rustup`).

```bash
# From the repo
cargo install --path crates/pf-cli --locked

# Or directly from git (main branch)
cargo install --locked --git https://github.com/rysweet/Powderfinger powderfinger

powderfinger --version
```

You will still need `terraform` and `az` on `$PATH` for deploy / investigate
commands.

### 2. Homebrew (when formula lands in the tap)

A formula template lives in
[`packaging/homebrew/powderfinger.rb`](packaging/homebrew/powderfinger.rb). Once
it is published to `rysweet/homebrew-tap`:

```bash
brew tap rysweet/tap
brew install powderfinger            # released version
brew install --HEAD powderfinger     # build from main
```

Homebrew pulls in `azure-cli` and `terraform` as declared dependencies.

### 3. Docker (GHCR)

The release workflow publishes images to GitHub Container Registry on every
`v*.*.*` tag. The image is based on `debian:bookworm-slim` and bundles
`powderfinger`, `terraform`, and `azure-cli`.

```bash
docker pull ghcr.io/rysweet/powderfinger:latest

# Run against your local Azure credentials
docker run --rm -it \
    -v "$HOME/.azure:/home/pf/.azure" \
    -v "$PWD:/work" -w /work \
    ghcr.io/rysweet/powderfinger:latest analyze CWE-532
```

Pin to a specific release tag in CI, e.g.
`ghcr.io/rysweet/powderfinger:v0.1.0`.

---

## End-to-End Walkthrough

For a guided, demo-driven tour of both halves of Powderfinger using only
captured-from-real-runs CLI output, see the
[End-to-End Walkthrough](https://rysweet.github.io/Powderfinger/tutorials/walkthrough/)
([source](docs/tutorials/walkthrough.md)).

Additional tutorials:

- [All Features End-to-End](docs/tutorials/all-features-end-to-end.md) — runnable tour of every major feature, validated on a real Azure tenant
- [Runtime Threat Detection](docs/tutorials/runtime-threats.md) — detect active threats via Activity Log streaming
- [Attack Paths & Choke Points](docs/tutorials/attack-paths-choke-points.md) — visualize attack graphs and identify remediation priorities
- [Self-Improvement with the Gym](docs/tutorials/self-improvement.md) — let agents climb the detection ladder automatically

The full documentation site is published at
**<https://rysweet.github.io/Powderfinger/>**.

---

## Quickstart (validated in Azure)

The shortest path from clone to a real Azure deploy + investigation. Every
step below was executed end-to-end against subscription `DefenderATEVET17`
on a current commit; the captured output is verbatim.

> **Cost:** ~$0.05/hour for the App Service Plan (B1) and Basic SQL DB. Run
> `terraform destroy` when finished.

```bash
# 1. Build
cargo build --release --bin powderfinger
PF=./target/release/powderfinger

# 2. Pick a CWE, generate Terraform
$PF deploy-cwe CWE-89 --output-dir /tmp/pf-quickstart

# 3. Make resource names unique (deploy-cwe uses static names; see issue #154)
SUFFIX=$(openssl rand -hex 3)
sed -i "s/\"rg-9\"/\"rg-pf-quickstart-$SUFFIX\"/; \
        s/\"plan-cwe89\"/\"plan-cwe89-$SUFFIX\"/g; \
        s/\"app-cwe89\"/\"app-cwe89-$SUFFIX\"/g; \
        s/\"db-cwe89\"/\"db-cwe89-$SUFFIX\"/g; \
        s/\"db-db-cwe89\"/\"sqldb-$SUFFIX\"/g" /tmp/pf-quickstart/main.tf

# 4. Deploy to Azure
cd /tmp/pf-quickstart
az login   # (or be already logged in)
export ARM_SUBSCRIPTION_ID=$(az account show --query id -o tsv)
export TF_VAR_sql_admin_password='Replace-Me-1234!'
export TF_VAR_location=westus3   # SQL provisioning is restricted in some regions
terraform init -input=false
terraform apply -auto-approve
```

Real `terraform apply` output (truncated):

```text
azurerm_mssql_database.vulnerable: Creation complete after 1m53s
azurerm_linux_web_app.vulnerable: Creation complete after 51s

Apply complete! Resources: 1 added, 0 changed, 1 destroyed.

Outputs:
resource_group_name = "rg-pf-quickstart-9999bd"
sql_server_fqdn     = "db-cwe89-9999bd.database.windows.net"
webapp_url          = "https://app-cwe89-9999bd.azurewebsites.net"
```

```bash
# 5. Investigate the deployed environment
TENANT=$(az account show --query tenantId -o tsv)
SUB=$(az account show --query id -o tsv)
$PF investigate run "$TENANT" --subscription "$SUB" \
    --resource-group rg-pf-quickstart-$SUFFIX \
    --require-agentic 50 \
    -o /tmp/pf-investigate
```

Real `investigate run` output:

```text
╔══ Powderfinger Investigation ══╗
║ Tenant:       3cd87a41-1f61-4aef-a212-cefdecd9a2d1
║ Pattern:      pipeline
║ Subscription: 9b00bc5e-9abc-45de-9958-02a9d9277b16
║ RG filter:    rg-pf-quickstart-9999bd
║ Output:       /tmp/pf-investigate
╚════════════════════════════════╝

=== Investigation Report ===
  Findings:      294
  Critical:      4
  High:          21
  Medium:        41
  Low:           228
  Remediations:  294

  Report written to: /tmp/pf-investigate/investigation-report.json
  Summary written to: /tmp/pf-investigate/findings-summary.md
  SARIF written to: /tmp/pf-investigate/findings.sarif
```

```bash
# 6. Always destroy when done
terraform destroy -auto-approve
```

For the full tour with all subcommands, see the
[End-to-End Walkthrough](docs/tutorials/walkthrough.md).

---

## Quick Start: 🔴 Deploy a Vulnerable Environment

**Prerequisites**: Rust toolchain, Azure CLI (`az login`), Terraform — see
[Installation](#installation) for cargo / Homebrew / Docker options.

```bash
# Build Powderfinger
cargo build

# 1. Look up a weakness
powderfinger analyze CWE-532
#    → Shows: Log Insertion vulnerability, severity, ATT&CK mapping, Azure resources needed

# 2. Generate Terraform for a single weakness
powderfinger generate CWE-287
#    → Outputs: main.tf with intentionally misconfigured Azure resources

# 3. Use natural language instead of CWE IDs
powderfinger scenario "credential theft via exposed storage keys" -a generate
#    → Resolves description → CWE-522, CWE-798 → generates Terraform for both

# 4. Compose multiple weaknesses into a killchain
powderfinger compose CWE-287 CWE-200 CWE-284 CWE-522
#    → Chains: auth failure → info leak → access control → credential exposure

# 5. Deploy to Azure (generates + runs terraform apply)
powderfinger deploy CWE-287 CWE-200 --output-dir ./deploy --apply
#    → Provisions real vulnerable resources in your Azure subscription

# 6. Deploy a reference killchain (Nationfirst or Ridgeline)
powderfinger pipeline nationfirst --output-dir ./deploy
#    → 6-chain MSecADAPT scenario: mailbox access → app reg abuse → Key Vault exfil

# 7. Validate that generated templates are syntactically correct
powderfinger validate ./deploy --all

# 8. Browse the catalog interactively (pick a category → CWE → deploy)
powderfinger explore
#    → TUI menu: OWASP Top 10, Injection, Auth, Crypto, ... → select → Deploy

# 9. Deploy a pre-built pack in one command (training / testing)
powderfinger scenario --list
#    → owasp-top10    16 CWEs  — OWASP Top 10 (2021)
#      nist-800-53     7 CWEs  — NIST 800-53 control-failure CWEs
#      cis-benchmarks  7 CWEs  — CIS Azure Benchmark misconfigurations
powderfinger scenario owasp-top10 --output-dir ./out
#    → Deploy the full OWASP Top 10 in one command for training/testing.
#      Generates one Terraform subdir per CWE under ./out/owasp-top10/<cwe-id>/.
```

**What you get**: Terraform templates that provision Azure resources with specific, intentional misconfigurations matching CWE patterns. Use these to test whether Defender, Sentinel, or your SIEM detects the weakness.

---

## Quick Start: 🔵 Investigate an Azure Tenant

**Prerequisites**: Azure CLI authenticated (`az login`) with Reader access to the target tenant

```bash
# 1. List available investigation patterns
powderfinger investigate patterns
#    → Shows: pipeline, debate, swarm, hierarchical, mapreduce, consensus, iterative

# 2. Run a basic investigation (pipeline pattern)
powderfinger investigate run YOUR_TENANT_ID --pattern pipeline
#    → Runs: static scan → config extraction → correlation → attack paths → remediation
#    → Outputs: investigation-report.json, findings-summary.md, findings.sarif

# 2b. Gate on agentic success rate (fail if <50% of agents succeed)
powderfinger investigate run YOUR_TENANT_ID --pattern pipeline --require-agentic 50

# 3. Run a fast parallel investigation (swarm pattern)
powderfinger investigate run YOUR_TENANT_ID --pattern swarm -o ./results
#    → All 29 agents run in parallel, findings merged by verdict-synthesizer

# 4. Run against a specific subscription
powderfinger investigate run YOUR_TENANT_ID \
    --pattern pipeline \
    --subscription YOUR_SUBSCRIPTION_ID

# 5. Use a different Azure identity (multi-tenant)
powderfinger investigate run YOUR_TENANT_ID \
    --pattern debate \
    --azure-config-dir ~/.azure-other-tenant

# 6. Export findings in a specific format (single-file output)
powderfinger investigate run YOUR_TENANT_ID --format sarif -O findings.sarif
powderfinger investigate run YOUR_TENANT_ID --format html -O report.html
powderfinger investigate run YOUR_TENANT_ID --format json -O findings.json
# Supported formats: text | json | sarif | html
# SARIF output is ready for upload to GitHub Code Scanning:
#   gh api /repos/OWNER/REPO/code-scanning/sarifs -F sarif=@findings.sarif

# 7. Score investigation quality against the gym
powderfinger gym level 13    # Finding coverage: did we find ≥60% of known CWEs?
powderfinger gym level 14    # False positive rate: ≤10% against clean resources?
powderfinger gym level 15    # Remediation quality: ≥80% actionable guidance?
```

**What you get**: A structured report with every finding mapped to a CWE, severity-rated, with Azure resource IDs, evidence, and remediation steps. Outputs in JSON (machine-readable), Markdown (human-readable), SARIF 2.1.0 (GitHub Code Scanning / security dashboards), and HTML (standalone, dark-mode report).

---

## How the Two Halves Work Together

```bash
# Step 1: Deploy known-vulnerable infrastructure
powderfinger deploy CWE-284 CWE-311 CWE-522 --output-dir ./deploy --apply

# Step 2: Investigate the tenant you just deployed to
powderfinger investigate run YOUR_TENANT_ID --pattern swarm -o ./results

# Step 3: Score — did the investigation find what you deployed?
powderfinger gym level 13

# Step 4: Improve agent prompts based on what was missed
powderfinger improve run --target 13
powderfinger improve climb --target 15 --max-cycles 5
```

This is the core feedback loop: 🔴 deploy weakness → 🔵 investigate → ⚖️ score → improve → repeat.

---

## CWE Knowledge Graph

Both halves share a single CWE knowledge graph with **959 entries** (full MITRE CWE Research Concepts, View 1000):

| Tier | Coverage | Description |
|------|----------|-------------|
| Catalog | 959 CWEs | Full MITRE hierarchy, categories, ATT&CK mappings |
| Terrain rules | 223+ CWEs | Azure resource plans for Terraform deployment |
| AWS terrain rules | 25 CWEs | Pilot coverage for the AWS provider |
| Scanner rules | 230+ CWEs | Static property checks across 24 Azure resource domains |
| OWASP Top 10 | 100% | All 10 categories with deployable templates |
| OWASP Benchmark | 2,740 test cases | 11 categories, queryable via CLI |
| MITRE Top 25 | 100% | All 25 most dangerous software weaknesses |

```bash
# Check coverage at a glance
powderfinger cwe-coverage

# Semantic search across the 959-CWE catalog
powderfinger analyze --semantic "server-side request forgery"

# Query OWASP Benchmark test cases
powderfinger owasp benchmark all
powderfinger owasp benchmark CWE-89
```

See [Semantic CWE Search](docs/howto/semantic-cwe-search.md).

## Reference Killchains

Two real-world attack scenarios from MSecADAPT serve as the ground truth for evaluation:

- **Nationfirst (Eval A)**: 6 chains — mailbox access, app registration abuse, role escalation, Key Vault exfiltration
- **Ridgeline (Eval B)**: 6 chains — PIM abuse, group ownership takeover, VM managed identity abuse

All 12 chains pass `terraform validate`. The gym evaluates both deployment quality (D6-D7) and investigation detection (D13) against these scenarios.

## 🔴 Weakness Deployment — Details

### Providers

- **Azure** (default) — full catalog across all supported CWEs.
- **AWS** — pilot coverage across 25 CWEs via `--provider aws`. See [AWS Provider Pilot](docs/howto/aws-provider.md).

### Scenario Command

Natural language → CWE resolution → Terraform, using 4-pass resolution:

```bash
powderfinger scenario run "buffer overflow leading to remote code execution"
powderfinger scenario run "OWASP A01 broken access control" -a generate
powderfinger scenario run "data exfiltration via misconfigured storage" -a deploy
```

Supports 96 concept keywords covering injection, XSS, SSRF, deserialization, privilege escalation, and more.

### Scenario Packs

Built-in packs (OWASP Top 10, NIST 800-53, CIS benchmarks) and installable external packs (e.g. APT29 emulation):

```bash
powderfinger scenario list
powderfinger scenario install <url-or-path>
powderfinger scenario info <name>
powderfinger scenario uninstall <name>
```

See [Install a Scenario Pack](docs/howto/install-scenario-pack.md).

### Cost Governance

`powderfinger deploy` runs a pre-flight cost estimator and enforces an optional `--max-cost` gate before provisioning anything:

```bash
powderfinger deploy CWE-89 --max-cost 10   # aborts if estimate exceeds $10/mo
```

See [Cost Governance](docs/howto/cost-governance.md).

### Rule Authoring

Scaffold new terrain + scanner rules + fixtures for any CWE:

```bash
powderfinger rule new CWE-352 --resource web_app --severity high
powderfinger rule list   # show coverage tier per CWE
```

See [Authoring New Rules](docs/howto/authoring-rules.md).

### Evaluation Framework (pf-eval)

| Level | Test | Target |
|-------|------|--------|
| L1-L2 | CWE Lookup + NL Analysis | 100%/≥80% |
| L3-L4 | Resource Planning + Misconfig | Correct types + vulns |
| L5-L6 | Terraform Generation + Validation | Valid HCL, 12/12 ✅ |
| L7-L8 | Deploy + Verify | Exploitable weakness |
| L9-L12 | Killchain Composition + Cross-Validation | All 12 chains |

## 🔵 Weakness Investigation — Details

### Workflow Patterns

| Pattern | Description | Best For |
|---------|-------------|----------|
| Pipeline | Sequential: scan → extract → correlate → paths → remediate | General-purpose |
| Debate | Adversarial: exploit-analyst vs defense-analyst + verdict | Contested findings |
| Swarm | Parallel: all agents simultaneously, merge findings | Speed |
| Hierarchical | Lead agent delegates to specialists | Complex tenants |
| MapReduce | Per-resource-group parallel, cross-RG merge | Large tenants |
| Consensus | Vote-based finding validation | High confidence |
| Iterative | Repeated passes until convergence | Deep analysis |

### Static Scanner

230+ CWE-specific rules across 24 Azure resource domains. No LLM required — all property-based:

Storage · SQL · Network · Identity · Crypto · Containers · API Management · Messaging · Monitoring · Key Vault · Cosmos DB · Web Apps · Caching · IAM · (and 10 more)

Rule quality is measured against the OWASP Benchmark corpus via `powderfinger scanner metrics` — see [Scanner Metrics](docs/reference/scanner-metrics.md).

### Output Formats

Investigation output is available as JSON, Markdown, SARIF 2.1.0 (with MITRE ATT&CK technique/tactic tags for GitHub Code Scanning), and standalone HTML. See [Investigate a Tenant](docs/howto/investigate-tenant.md).

### Shift-Left at PR Time (`scan-plan`)

Run the same scanner against a Terraform plan before any infrastructure is created. `powderfinger scan-plan plan.json --format sarif` produces SARIF for GitHub Code Scanning; `--format github-pr-comment` produces a markdown table you can post with `gh pr comment`; `--fail-on high` (default) makes the command exit non-zero when a finding meets or exceeds the threshold so it can gate a PR. See [Shift-Left at PR Time](docs/howto/shift-left-pr-time.md).

### Killchain Correlation

The killchain correlator chains individual findings into attack paths against the nationfirst, ridgeline, and OWASP reference templates:

```bash
powderfinger investigate chains <run-dir>
```

See [Detect Killchains](docs/howto/detect-chains.md).

### Event-Driven Investigation

`powderfinger investigate watch` tails the Azure Activity Log and dispatches investigations on matching events — useful for continuous drift/incident detection:

```bash
powderfinger investigate watch --config examples/watch.yaml
```

See [Event-Driven Investigation](docs/howto/event-driven-investigation.md).

### Deploy-Time Shift-Left (preview)

`powderfinger serve` runs an HTTP webhook that subscribes to Azure Event Grid `Microsoft.Resources.ResourceWriteSuccess` events, scans each newly-provisioned resource via ARM, and publishes findings to Microsoft Defender for Cloud as custom `Microsoft.Security/assessments` — surfacing misconfigurations the moment they are created, not the next night.

```bash
powderfinger serve --bind 0.0.0.0:8080 --subscription <SUBSCRIPTION_ID>
```

A reference Bicep template (`examples/shift-left/main.bicep`) deploys it as a Function App with managed identity, Event Grid system topic, and Application Insights. See [Deploy-Time Shift-Left](docs/howto/shift-left-deploy-time.md).

### Remediation

Plan → Apply → Verify lifecycle with Terraform fix templates and az CLI commands. Findings track through: Planned → Applying → Applied → Verifying → Verified/Failed/RolledBack.

Use `powderfinger remediate run <run-id>` to close the loop on an existing run directory — it loads findings, writes `remediation.tf`, runs `terraform apply` (when available), re-scans, and prints a before/after report.

A history DB records success rates per CWE/template, and `remediate propose` generates draft templates for CWEs that have no coverage yet. See [Remediation Verification Loop](docs/howto/remediation-verify.md) and [Remediation Learning](docs/howto/remediation-learning.md).

### Visualization

Two visualization commands turn investigation results into interactive reports:

```bash
# Attack-path graph — Cytoscape.js-powered visualization of resource relationships
powderfinger report attack-paths CWE-284 CWE-522 --format mermaid
#    → Attack-path graph (nodes = Azure resources, edges = attack steps)
#    Formats: mermaid (default) | dot | json

# Security dashboard — Chart.js severity distribution + finding details
powderfinger report dashboard findings.sarif -o dashboard.html --open
#    → Self-contained HTML dashboard with severity pie chart, finding table, and CWE breakdown
```

The dashboard command produces a fully self-contained HTML file (no external dependencies) suitable for sharing with stakeholders or embedding in CI artifacts.

### Investigation Agents

29 agents across both halves:

| Role | Agents |
|------|--------|
| **🔴 Killchain generation** (17) | cwe-analyst, terrain-planner, terraform-expert, killchain-composer, deployment-agent, exploit-prober, detection-scorer, owasp-mapper, scenario-resolver, severity-assessor, connection-mapper, resource-optimizer, feedback-analyst, prompt-improver, gym-evaluator, regression-tracker, benchmark-runner |
| **🔵 Investigation** (12) | posture-mapper, iam-path-analyst, credential-chain-analyst, misconfig-auditor, attack-path-synthesizer, exploit-analyst, defense-analyst, verdict-synthesizer, remediation-advisor, tenant-scanner, network-exposure-mapper, secrets-auditor |

## ⚖️ Detection Gym (pf-gym)

Progressive evaluation spanning both halves — 15 D-levels:

| Level | What it Tests | Threshold | Half |
|-------|--------------|-----------|------|
| D1 | CWE classification | ≥80% F1 | 🔴 |
| D2 | Resource localization | ≥70% accuracy | 🔴 |
| D3 | Phase assignment | ≥60% coverage | 🔴 |
| D4 | Connection detection | ≥50% recall | 🔴 |
| D5 | Full chain detection | ≥70% all metrics | 🔴 |
| D6 | Nationfirst scenarios | ≥60% phase coverage | 🔴 |
| D7 | Ridgeline scenarios | ≥60% phase coverage | 🔴 |
| D8 | Negative-case specificity | ≤5% FP rate | 🔴 |
| D9 | Severity calibration | ≥75% accuracy | 🔴 |
| D10 | Cross-evaluation | ≥50% both scenarios | 🔴 |
| D11 | Regression detection | No score regression | ⚖️ |
| D12 | Stability over 5+ runs | Consistent results | ⚖️ |
| D13 | Investigation finding coverage | ≥60% CWE recall | 🔵 |
| D14 | False positive rate | ≤10% against clean | 🔵 |
| D15 | Remediation quality | ≥80% actionable | 🔵 |

## Crates

| Crate | Half | Purpose |
|-------|------|---------|
| `pf-types` | Shared | Core domain types (Weakness, Killchain, Resource, Finding) |
| `pf-cwe` | Shared | CWE knowledge graph — 959 CWEs, hierarchy, categories, ATT&CK |
| `pf-terrain` | 🔴 | CWE → Azure resource planning (223 CWEs) |
| `pf-terraform` | 🔴 | Terraform HCL generation (20+ Azure resource types) |
| `pf-catalog` | 🔴 | Content-addressed template catalog with flashcards |
| `pf-composer` | 🔴 | Multi-step killchain composition |
| `pf-deployer` | 🔴 | Azure deployment via Terraform |
| `pf-validator` | 🔴 | Deployment validation and exploit probes |
| `pf-investigate` | 🔵 | Cloud investigation orchestrator, static scanner, reports |
| `pf-workflow` | 🔵 | 7 multiagent patterns + remediation lifecycle |
| `pf-agent` | 🔵 | Agent runtime (trait, cards, LLM client, tools) |
| `pf-eval` | ⚖️ | L1-L12 evaluation + OWASP Benchmark (2,740 test cases) |
| `pf-gym` | ⚖️ | D1-D15 detection gym with benchmarks |
| `pf-improve` | ⚖️ | Self-improvement gym-climbing loop |
| `pf-otel` | Shared | OpenTelemetry instrumentation (spans, metrics, LLM cost) |
| `pf-prompts` | Shared | Compile-time embedded LLM prompt templates (see [docs/reference/prompts.md](docs/reference/prompts.md)) |
| `pf-aws` | 🔵 | AWS cloud scanner — static misconfiguration detection (25 CWEs) |
| `pf-runtime` | 🔵 | Runtime threat detection from Azure Activity Logs and Sign-in Logs |
| `pf-watcher` | 🔵 | Event-driven Activity Log watcher that triggers investigations |
| `pf-shift-left` | 🟢 | Deploy-time shift-left webhook for Azure Event Grid |
| `pf-rule-scaffold` | Shared | Scaffold new terrain + scanner rules from a CWE ID |
| `pf-cli` | Shared | CLI binary (`powderfinger`) |

## Coding Standards

- Rust modules ≤ 400 lines
- Test coverage ≥ 70% (current: 1600+ tests across 22 crates)
- All public types: `Serialize, Deserialize, Debug, Clone`
- `thiserror` for errors, `anyhow` only in binaries
- Never push to main — feature branch → PR → squash merge

## Dependencies

Built on the [amplihack](https://github.com/rysweet/amplihack) ecosystem:
- **[RustyClawd](https://github.com/rysweet/RustyClawd)** — Agent base framework
- **[amplihack-recipe-runner](https://github.com/rysweet/amplihack-recipe-runner)** — YAML workflow orchestration
- **[agent-kgpacks](https://github.com/rysweet/agent-kgpacks)** — Knowledge graph packs

## License

MIT
