# Tutorial: All Powderfinger Features End-to-End

A single, runnable tour of every major Powderfinger capability landed through PR #264 — from CWE catalog inspection, through scenario packs, shift-left scanning, live Azure investigation, killchain correlation, attack-path graphs, SARIF dashboards, continuous validation snapshots, the detection gym, and self-improvement.

This tutorial was authored and validated against tenant `DefenderATEVET17`
(subscription `9b00bc5e-9abc-45de-9958-02a9d9277b16`). All sample outputs
are real; all commands ran end-to-end on commit `7bd20b6`.

## Prerequisites

```bash
# Build the release binary (used everywhere below).
cd /path/to/Powderfinger
cargo build --release --bin powderfinger
export PF=$PWD/target/release/powderfinger

# Authenticate to Azure (the CLI uses your default subscription unless --subscription is passed).
az login
az account set --subscription "DefenderATEVET17"

# Pick a working directory for run artifacts.
mkdir -p /tmp/pf-tour && cd /tmp/pf-tour
```

You'll need:

- Rust ≥ 1.75 (`cargo --version`)
- Azure CLI with reader access to the target subscription
- `terraform` 1.6+ (only for the shift-left section)

## Visual Overview

The following diagrams illustrate three key Powderfinger outputs referenced
throughout this tutorial.

### SARIF Dashboard

![SARIF Dashboard](sarif-dashboard.svg)

### Attack-Path Graph (Mermaid rendering)

![Attack-Path Mermaid](attack-path-mermaid.svg)

### CWE Coverage Matrix

![Coverage Matrix](coverage-matrix.svg)

---

## 1. Inspect coverage — what does Powderfinger know?

The catalog spans 959 CWEs; 223 of them have terraform terrain templates, 230
have static-scanner rules, and 23 are marked agent-detectable. `cwe-coverage`
shows the matrix.

```bash
$PF cwe-coverage | head -8
```

```
╔══════════════════════════════════════════════════════════════╗
║                  Powderfinger CWE Coverage                  ║
╠══════════════════════════════════════════════════════════════╣
║ Catalog: 959  Terrain: 223  Scanner: 230  Agent:  23     ║
╠═══════════╦═════════╦═════════╦═════════╦══════════════════╣
║ CWE ID    ║ Catalog ║ Terrain ║ Scanner ║ Agent-Detectable ║
╠═══════════╬═════════╬═════════╬═════════╬══════════════════╣
║ CWE-100   ║    ✓    ║    ✓    ║    ✓    ║         ·          ║
║ CWE-1004  ║    ✓    ║    ✓    ║    ✓    ║         ✓          ║
```

Use `--format json` to feed the matrix into other tooling.

## 2. Scenario packs — pre-built CWE bundles

`scenario` is a single command that resolves a *natural-language description*,
a *built-in pack*, or an *external pack* into a deployable Terraform tree.

```bash
$PF scenario list
```

```
Available scenario packs:
  cis-benchmarks     7 CWEs  [built-in]  — CIS Azure Benchmarks
  nist-800-53        7 CWEs  [built-in]  — NIST 800-53 access-control failures
  owasp-top10       16 CWEs  [built-in]  — OWASP Top 10 (2021)
```

Resolve the OWASP pack to local Terraform — no Azure resources are created
until you `terraform apply` yourself.

```bash
$PF scenario run owasp-top10 --output-dir ./owasp
ls owasp/owasp-top10/    # 16 cwe-* directories, each a standalone module
```

## 3. Shift-left — scan a Terraform plan before apply

Plug Powderfinger's static scanner into your CI by piping `terraform show -json`
through `scan-plan`. The exit code is non-zero when findings exceed the
`--fail-on` threshold (default `high`).

```bash
cd ./owasp/owasp-top10/cwe-287
terraform init -backend=false
terraform plan -out plan.out
terraform show -json plan.out > plan.json

$PF scan-plan plan.json --format text | head
```

```
Found 81 finding(s):
  [Medium] CWE-400 — API Management allows unthrottled access on azurerm_api_management.killchain
      evidence: API Management does not require subscriptions — no rate limiting
      remediation: Require subscriptions on API Management products/APIs.
  [High]   CWE-322 — APIManagement without mutual TLS …
  [Medium] CWE-347 — ApiManagement without signature verification …
```

Other formats: `--format sarif`, `--format json`, `--format github-pr-comment`.

## 4. Live Azure investigation

This is the heart of Powderfinger. `investigate run` enumerates a tenant,
applies the static scanner, dispatches agentic deep-dives where rules are
inconclusive, and writes JSON / SARIF / Markdown reports.

```bash
TENANT=$(az account show --query tenantId -o tsv)
SUB=$(az account show --query id -o tsv)

$PF investigate run "$TENANT" \
  --subscription "$SUB" \
  --output-dir runs/inv1 \
  --pattern pipeline
```

```
╔══ Powderfinger Investigation ══╗
║ Tenant:       3cd87a41-1f61-4aef-a212-cefdecd9a2d1
║ Pattern:      pipeline
║ Subscription: 9b00bc5e-9abc-45de-9958-02a9d9277b16
╚════════════════════════════════╝

=== Investigation Report ===
  Findings:      5460
  Critical:      106
  High:          1573
  Medium:        2908
  Low:           873
  Remediations:  5460
```

Outputs in `runs/inv1/`:

- `investigation-report.json` — structured report (consumable by tooling)
- `findings.sarif` — SARIF 2.1.0 with MITRE ATT&CK + compliance enrichments
- `findings-summary.md` — human-readable digest

Tip: `--require-agentic 50` fails the run if fewer than 50% of agentic deep-dives
succeed (good for CI gating).

## 5. Killchain correlation

Raw findings are useful; *chains* of findings tell adversary stories. The
`investigate chains` command matches your findings against named killchain
signatures.

```bash
$PF investigate chains runs/inv1
```

```
Detected Killchains
  Findings analyzed: 5460
  Signatures matched: 4

  SIGNATURE                                  MATCH%  STATUS    STEPS
  Nationfirst: Identity → Mailbox Exfiltr…   100%  FULL      CWE-522 → CWE-287 → CWE-269 → CWE-552
  Ridgeline: Compute → Identity → Storage…    50%  PARTIAL   CWE-918 → CWE-798
  OWASP: Auth Bypass → IDOR → Sensitive D…   100%  FULL      CWE-287 → CWE-639 → CWE-200
  OWASP: SSRF → IMDS Cred Theft → Privile…   100%  FULL      CWE-918 → CWE-522 → CWE-284
```

`PARTIAL` means some chain steps matched and others did not — start your
remediation there to break the chain.

## 6. Attack-path graphs and choke points

Render any chain as a Mermaid, DOT, or JSON graph annotated with exploitability
scores.

```bash
$PF report attack-paths CWE-522 CWE-287 CWE-269 CWE-552 -f mermaid
```

```
graph LR
    step-1((Insufficiently Protected Credentials))
    step-1 -.- step-1_info["CWE-522 score=5.0"]
    step-2[Improper Authentication]
    …
Attack Graph: attack-path-CWE-522-CWE-287-CWE-269-CWE-552 (4 nodes, 3 edges)
Overall risk score: 4.1/10.0

Critical path (by exploitability):
  1. Insufficiently Protected Credentials [CWE-522] — score=5.0, phase=CredentialAccess
  2. Improper Authentication            [CWE-287] — score=4.4, phase=Custom("CWE-287")
  3. Improper Privilege Management      [CWE-269] — score=3.8, phase=PrivilegeEscalation
  4. Files/Dirs Accessible to External  [CWE-552] — score=3.1, phase=Custom("CWE-552")
```

Use `-f dot | dot -Tsvg > path.svg` for diagrams; `-f json` for tooling.

## 7. Interactive HTML SARIF dashboard

`report dashboard` turns the SARIF file into a single self-contained HTML page
with filters by severity, CWE, resource group, and MITRE technique.

```bash
$PF report dashboard runs/inv1/findings.sarif -o runs/inv1/dashboard.html
# 3.4 MB single-file dashboard — open it in any browser.
```

The dashboard surfaces:

- Severity histograms (critical / high / medium / low)
- Top CWEs and most-affected resources
- Per-rule MITRE ATT&CK technique tags
- Linked compliance-control mappings (CIS Azure, NIST 800-53)

## 8. Continuous validation — `watch`

`watch` re-runs the investigation on a schedule, persists snapshots, and
surfaces deltas (new / resolved / regressed findings) over time.

```bash
# One-shot run for CI / smoke tests:
$PF watch "$TENANT" --once \
  --subscription "$SUB" \
  --snapshot-dir runs/snaps

# Continuous (every hour, capped at 100 snapshots):
$PF watch "$TENANT" --interval 3600 --max-snapshots 100 \
  --snapshot-dir runs/snaps
```

List and diff snapshots:

```bash
$PF investigate history          # tabular view of every saved run
$PF investigate compare <BASELINE_ID> <CURRENT_ID>
```

```
╔══ Investigation Comparison ══╗
║ Findings Δ:  +6
║ Critical Δ:  +1
║ Resources Δ: +0
╚════════════════════════════════╝

🔴 New findings (53):
  [High]     CWE-922 — Storage account network access not restricted
  [Critical] CWE-284 — Storage account firewall allows all networks
  …
```

`watch` writes structured JSON deltas to the snapshot directory so you can wire
alerts on regressions.

## 9. Event-driven investigation

`investigate watch` (note: distinct from the validator `watch` above) listens to
Azure Activity Logs and dispatches investigations when triggers fire — useful
for "secret read" or "RBAC role escalation" alarms.

```bash
$PF investigate watch --config examples/watch.yaml --once
```

The YAML supports multiple triggers, each pairing an Activity-Log filter with
an investigation pattern (`pipeline`, `nationfirst`, `ridgeline`, …). See
`docs/howto/event-driven-investigation.md` for the full schema.

## 10. The detection gym

The gym is a graded benchmark suite for *detection accuracy*. D1 is CWE
classification; D-levels climb to phase mapping, connectivity, and full
killchain composition.

```bash
$PF gym level 1
```

```
╔══ Detection Level D1 ══╗
║ ✓ PASS
║ Target:  ≥90% CWE classification accuracy
║ Actual:  100% (5/5)
║ F1:      100.0%
╚═══════════════════════╝
```

Run the whole ladder with `$PF gym all --max 12`, or import an external
benchmark with `$PF gym external --pack <path>`.

## 11. Self-improvement — `improve climb`

When the gym fails at level N, `improve climb` triggers an LLM cycle that
analyses the failure, proposes an agent-prompt patch, applies it, and re-runs
the gym — repeating until it reaches the target D-level or hits `--max-cycles`.

```bash
$PF improve climb --target 5 --max-cycles 3
$PF improve history       # what was changed and why
```

The `pf-improve` crate writes structured *climb logs* under `runs/climb/` so
you can audit prompt drift over time.

## 12. Remediation: propose, apply, verify

Powderfinger ships Terraform fix templates for common high-severity findings.
The `remediate` command wraps the propose-→apply-→re-scan loop.

```bash
$PF remediate stats                   # success rates per CWE/template
$PF remediate propose --cwe CWE-284   # generate a fix for a CWE without coverage
$PF remediate run --run-dir runs/inv1 # apply known fixes and re-scan to verify
```

## 13. AWS skeleton (multi-cloud preview)

> **PREVIEW: not yet validated end-to-end.** The `--cloud aws --demo` path
> exercises enumeration, scanning, and killchain correlation against synthetic
> AWS resources. Production AWS tenants have not been validated in CI.

Investigation supports `--cloud aws` end-to-end (enumeration, scanning,
killchain correlation) for AWS terrain. Scenario packs and remediation
templates are still Azure-first; AWS coverage is expanding cycle-by-cycle.

```bash
$PF investigate run <aws-account-id> --cloud aws --demo --output-dir runs/aws1
```

## 14. OTel observability dashboard

> **PREVIEW: not yet validated end-to-end.** The `powderfinger dashboard up`
> and `powderfinger dashboard down` commands require a Docker Compose stack
> that has not been validated in CI. Use at your own discretion.

Every command emits OpenTelemetry traces. Spin up a local Grafana + Tempo +
Prometheus stack with one command:

```bash
$PF dashboard up        # docker compose under the hood; use `down`/`status` to control
$PF investigate run "$TENANT" --otel-endpoint http://localhost:4317
# open http://localhost:3000 (Grafana) — pre-seeded dashboards for agent latency,
# scanner pass/fail rates, gym climb progress.
```

## 15. Analyze a CWE

`analyze` looks up a single CWE by ID or searches the catalog by keyword or
semantic similarity.

```bash
# Exact CWE lookup
$PF analyze CWE-79

# Semantic search across the catalog
$PF analyze --semantic "sql injection" --top-k 5 --format json
```

## 16. Compose a killchain

`compose` merges multiple CWEs into one Terraform deployment, resolving shared
resources and step connections.

```bash
$PF compose CWE-79 CWE-89 CWE-269
```

## 17. Interactive explorer

`explore` opens an interactive CWE browser where you pick a category (OWASP
Top 10, keyword, etc.), inspect individual CWEs, and optionally deploy.

```bash
$PF explore
```

## 18. Reference pipelines

`pipeline` builds full reference killchains. `deploy-pipeline` takes the
output and runs Terraform actions against Azure.

```bash
# List and generate all reference pipelines
$PF pipeline all --output-dir ./deploy

# Deploy a specific chain (plan only — no Azure cost)
$PF deploy-pipeline S1-EX-01 --action plan --output-dir ./deploy
```

## 19. Shift-left webhook server

`serve` runs an HTTP webhook that integrates with Azure Event Grid to push
Defender for Cloud assessments in near-real-time.

```bash
$PF serve --bind 0.0.0.0:8080 --subscription "$SUB" --dry-run
```

Use `--dry-run` to log assessment payloads without PUT-ing them.

## 20. Rule scaffolding

`rule new` generates skeleton terrain rules, scanner rules, and fixture stubs
for a CWE that does not yet have coverage.

```bash
$PF rule new CWE-94 --resource web_app --severity high --dry-run
```

Drop `--dry-run` to write files. Use `--force` to overwrite existing stubs.

## 21. Scanner metrics

`scanner metrics` computes per-rule precision, recall, and F1 against the
OWASP Benchmark corpus.

```bash
$PF scanner metrics --format markdown
```

## 22. Flashcard generation

`flashcard generate` creates study cards for every supported CWE — useful for
security training or quick reference.

```bash
$PF flashcard generate --output ./data/flashcards
ls ./data/flashcards/   # catalog.json + per-CWE card files
```

## 23. Killchain library

`library list` shows the pre-built killchain templates that ship with
Powderfinger.

```bash
$PF library list
```

## 24. Template feedback

`feedback` validates template syntax and resource coverage. Run it on the
entire catalog or a single CWE.

```bash
$PF feedback            # all templates
$PF feedback CWE-79     # single CWE
```

## What you've now exercised

You've touched the full Powderfinger surface: catalog → analyze → compose →
explore → scenario → shift-left → live investigation → chains → graphs →
dashboard → continuous validation → event-driven dispatch → detection gym →
self-improvement → remediation → multi-cloud preview → observability →
pipelines → deploy-pipeline → serve → rule scaffolding → scanner metrics →
flashcards → library → feedback. Each command above ran to completion on
DefenderATEVET17.

The companion script `examples/tutorials/all-features.sh` exercises every
offline step automatically; `examples/tutorials/all-features-teardown.sh`
cleans up afterward.

## Troubleshooting

### 1. `cargo build` fails with missing `openssl-sys`

**Symptoms:** Linker errors referencing `libssl` or `openssl-sys`.

**Fix:** Install the OpenSSL development headers for your platform:

```bash
# Debian / Ubuntu
sudo apt-get install -y libssl-dev pkg-config

# Fedora / RHEL
sudo dnf install -y openssl-devel pkg-config

# macOS
brew install openssl@3
export OPENSSL_DIR=$(brew --prefix openssl@3)
```

### 2. `terraform validate` fails inside a scenario directory

**Symptoms:** `Error: Could not load plugin` or provider version mismatch.

**Fix:** Ensure Terraform >= 1.6 and re-run `terraform init` in the scenario
directory:

```bash
terraform --version          # must be >= 1.6
cd ./owasp/owasp-top10/cwe-287
rm -rf .terraform .terraform.lock.hcl
terraform init -backend=false
terraform validate
```

### 3. Gym level D11 / D12 fails with "insufficient history"

**Symptoms:** `FAIL — need ≥5 historical runs`.

**Fix:** D11 (regression) and D12 (stability) require prior gym runs to
compare against. Run D1-D10 at least five times first:

```bash
for i in $(seq 1 5); do
  $PF gym all --max 10
done
$PF gym level 11
$PF gym level 12
```

### 4. `investigate run` exits with "no subscription found"

**Symptoms:** The CLI cannot determine which Azure subscription to use.

**Fix:** Set the subscription explicitly:

```bash
az login
az account set --subscription "YOUR_SUBSCRIPTION_NAME_OR_ID"
$PF investigate run "$TENANT" --subscription "$(az account show --query id -o tsv)" ...
```

### 5. `scan-plan` reports 0 findings on a known-vulnerable plan

**Symptoms:** `Found 0 finding(s)` when you expected matches.

**Fix:** Verify the plan JSON was produced by `terraform show -json`, not
`terraform plan -json` (the formats differ). The input must be a *show* JSON:

```bash
terraform plan -out plan.out
terraform show -json plan.out > plan.json   # correct
$PF scan-plan plan.json
```

## Where to go next

- [Walkthrough](walkthrough.md) — narrative demo for screen-recording
- [Attack Paths & Choke Points](attack-paths-choke-points.md) — choke-point analysis deep-dive
- [Runtime Threats](runtime-threats.md) — Activity-Log + Sign-in-Log threat hunting
- [Self-Improvement](self-improvement.md) — gym climbing in depth
- [Getting Started](getting-started.md) — quick-start guide
- `docs/howto/event-driven-investigation.md` — `investigate watch` config schema
- `docs/reference/` — full CLI and configuration reference
