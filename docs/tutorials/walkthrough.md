# End-to-End Walkthrough

A demo-driven tour of Powderfinger covering both halves of the system —
🔴 deploying intentional weaknesses and 🔵 investigating findings.

Every command and every output block on this page was captured verbatim from
a fresh `target/release/powderfinger` build. If a command behaves differently
on your machine, that is a bug — please file an issue.

**Time:** ~30 minutes. **Azure required:** No (an optional live-deploy
section at the end requires `az login` and incurs cost).

## Prerequisites

- Rust toolchain (`rustup`) **or** the published container image
- `terraform` ≥ 1.5 on your `$PATH`
- (Optional, for live deploy) `az login` against an Azure subscription you
  control

Build the binary once:

```bash
cargo build --release --bin powderfinger
```

```text
$ ./target/release/powderfinger --version
powderfinger 0.1.0
```

## 1. What's in the catalog?

Powderfinger ships with a CWE knowledge graph plus terrain rules, scanner
rules, and per-CWE agent cards. `cwe-coverage` is the one-shot dashboard:

```text
$ powderfinger cwe-coverage
╔══════════════════════════════════════════════════════════════╗
║                  Powderfinger CWE Coverage                  ║
╠══════════════════════════════════════════════════════════════╣
║ Catalog: 959  Terrain: 223  Scanner: 230  Agent:  23     ║
╠═══════════╦═════════╦═════════╦═════════╦══════════════════╣
║ CWE ID    ║ Catalog ║ Terrain ║ Scanner ║ Agent-Detectable ║
```

To see which CWEs are deployable end-to-end, list the OWASP Benchmark
coverage:

```text
$ powderfinger owasp coverage
OWASP Benchmark Coverage: 11/11 categories (100%)

Category                  CWE        Terrain  Probe    CWE DB   Deploy?
---------------------------------------------------------------------------
Path Traversal            CWE-22     ✓        ✓        ✓        YES
Command Injection         CWE-78     ✓        ✓        ✓        YES
Cross-Site Scripting      CWE-79     ✓        ✓        ✓        YES
SQL Injection             CWE-89     ✓        ✓        ✓        YES
LDAP Injection            CWE-90     ✓        ✓        ✓        YES
Weak Cryptography         CWE-327    ✓        ✓        ✓        YES
Weak Hashing              CWE-328    ✓        ✓        ✓        YES
Weak Randomness           CWE-330    ✓        ✓        ✓        YES
Trust Boundary Violation  CWE-501    ✓        ✗        ✓        YES
Insecure Cookie           CWE-614    ✓        ✗        ✓        YES
XPath Injection           CWE-643    ✓        ✓        ✓        YES
```

## 2. 🔴 Deploy a single CWE

`deploy-cwe` materialises a Terraform module that intentionally embodies a
specific weakness:

```text
$ powderfinger deploy-cwe CWE-89 --output-dir /tmp/pf-demo/cwe-89
=== Deploying Terraform for CWE-89: SQL Injection ===
  Resources planned: 4
    - ResourceGroup: rg-9
    - AppServicePlan: plan-cwe89
    - WebApp: app-cwe89
    - SqlDatabase: db-cwe89

  Files written to /tmp/pf-demo/cwe-89/:
    main.tf                1671 bytes
    providers.tf            355 bytes
    variables.tf            337 bytes
    outputs.tf              357 bytes
  Total: 4 files, 2720 bytes
```

The generated HCL is normal Terraform; you can validate it offline:

```text
$ cd /tmp/pf-demo/cwe-89 && terraform init -input=false && terraform validate
Terraform has been successfully initialized!
Success! The configuration is valid.
```

Open `main.tf` and you'll find an explicit comment marking the deliberate
misconfiguration so reviewers always know this is a planted weakness:

```hcl
# INTENTIONAL MISCONFIGURATION (CWE-89): HTTPS disabled
```

## 3. 🔴 Compose a scenario from natural language

Customers usually describe what they want in prose. `scenario run` turns NL
into a multi-step CWE chain plus generated Terraform:

```text
$ powderfinger scenario run "data exfiltration via misconfigured storage" \
    -a generate -o /tmp/pf-demo/scenario
╔══ Scenario Resolution ══╗
║ Input: data exfiltration via misconfigured storage
║ Steps: 2
╠═════════════════════════╗
║ 1. CWE-200 — Exposure of Sensitive Information [Collection]
║    Reason: Matched concept: data exfiltration
║ 2. CWE-311 — Missing Encryption of Sensitive Data [Collection]
║    Reason: Matched concept: data exfiltration
╚═════════════════════════╝

  CWE chain: CWE-200 → CWE-311

=== Generated ===
  Chain dir:  /tmp/pf-demo/scenario/CWE-200-CWE-311
  main.tf:    2429 bytes
  Vuln apps:  0
  Killchain:  2 steps, 1 connections
  Terraform:  ✓ valid
```

## 4. 🔴 Pre-built scenario packs

Three packs ship in-binary and more can be installed from the marketplace
(see [Install a Scenario Pack](../howto/install-scenario-pack.md)):

```text
$ powderfinger scenario list
Available scenario packs:
  cis-benchmarks                 7 CWEs  [built-in]  — CIS Azure Benchmarks — common cloud misconfigurations
  nist-800-53                    7 CWEs  [built-in]  — NIST 800-53 — top access-control and crypto failures
  owasp-top10                   16 CWEs  [built-in]  — OWASP Top 10 (2021) — ten category-representative CWEs
```

## 5. Semantic CWE search

The 959-entry catalog is searchable by meaning, not just ID:

```text
$ powderfinger analyze --semantic "server-side request forgery" --top-k 5
Semantic results for: server-side request forgery
CWE            score  name
CWE-918        0.538  Server-Side Request Forgery (SSRF)
CWE-352        0.416  Cross-Site Request Forgery (CSRF)
CWE-97         0.372  Improper Neutralization of Server-Side Includes (SSI) Within a Web Page
CWE-602        0.365  Client-Side Enforcement of Server-Side Security
CWE-650        0.280  Trusting HTTP Permission Methods on the Server Side
```

## 6. 🔵 Investigation patterns

The investigate half supports seven multi-agent collaboration patterns:

```text
$ powderfinger investigate patterns
Available investigation patterns:
  pipeline      — Sequential: scan → extract → correlate → paths → remediate
  debate        — Adversarial: exploit-analyst vs defense-analyst + verdict
  swarm         — Parallel: all specialists run simultaneously, merge findings
  hierarchical  — Lead agent delegates to specialists, synthesizes results
  mapreduce     — Per-resource-group parallel analysis, cross-RG merge
  consensus     — Vote-based: multiple agents validate each finding
  iterative     — Repeated passes until convergence
```

See [Use Recipes](../howto/use-recipes.md) for picking the right pattern.

## 7. 🔵 Killchain correlation on findings

Once an investigation has produced a `findings.json`, the killchain
correlator matches them against known attack signatures:

```text
$ powderfinger investigate chains ./investigate --format table
Detected Killchains
  Findings analyzed: 10
  Signatures matched: 1

  SIGNATURE                                MATCH%  STATUS    STEPS
  ------------------------------------------------------------------------------
  OWASP: SSRF → IMDS Cred Theft → Privile…    67%  PARTIAL   CWE-918 → CWE-522
      findings: 52c9df00-15fc-4a91-b59a-6e4ebf37ed6c → 254c95fa-5147-46a3-953d-4925475ee176
```

For real-time investigation triggered by Azure Activity Log events, see
[Event-Driven Investigation](../howto/event-driven-investigation.md).

## 8. Scanner precision/recall

Every scanner rule is benchmarked against fixtures so coverage claims are
falsifiable:

```text
$ powderfinger scanner metrics --format table
CWE           TP    FP    FN  Precision     Recall         F1
--------------------------------------------------------------
CWE-311        2     0     0      1.000      1.000      1.000
CWE-798        1     0     0      1.000      1.000      1.000
CWE-284        2     4     0      0.333      1.000      0.500
...
```

Rows with 0 TP / non-zero FP are honest reports of where the scanner is
over-firing — contribute golden fixtures to improve precision.

## 9. Closing the loop with `pf-gym`

`gym` is the offline harness that scores investigation correctness against
synthetic ground truth — fast, deterministic, no Azure needed:

```text
$ powderfinger gym all --max 3
╔══ pf-gym Detection Evaluation ══╗
║ D 1 ✓ F1=100% Phase=0% Conn=0%  ≥90% CWE classification accuracy
║ D 2 ✓ F1=100% Phase=100% Conn=100%  ≥80% resource localization
║ D 3 ✓ F1=100% Phase=100% Conn=100%  ≥85% phase assignment accuracy
╠═══════════════════════════════╣
║ 3/3 levels passed
╚═══════════════════════════════╝
History saved to .pf-gym-history.db
```

## 10. Coverage tiers and authoring rules

`rule list` shows per-CWE coverage tiers (catalog → terrain → scanner →
agent). Use it to find gaps you might want to fill:

```text
$ powderfinger rule list | head
CWE          Terrain  Scanner  Agent    Tier
--------------------------------------------------------------------
CWE-2          ✓        ✓        ·      terrain+scanner
CWE-5          ·        ·        ·      catalog only
CWE-6          ·        ·        ·      catalog only
...
CWE-20         ✓        ✓        ·      terrain+scanner
CWE-22         ✓        ✓        ·      terrain+scanner
```

`rule new` scaffolds a complete rule (terrain + scanner + fixtures) for any
CWE; the dry-run shows exactly what will be touched:

```text
$ powderfinger rule new CWE-1004 --resource web_app --severity medium --dry-run
Scaffold plan for CWE-1004 (Medium severity, resource=web_app)
  description: Sensitive Cookie Without HttpOnly Flag

Files to modify:
  + append terrain rule for CWE-1004 to ext2.rs
  + register CWE-1004 in supported_cwes()
  + append scanner rule for CWE-1004 to scanner_rules_gap6.rs
Files to create:
  + crates/pf-investigate/tests/fixtures/CWE-1004/positive.json
  + crates/pf-investigate/tests/fixtures/CWE-1004/negative.json
  + crates/pf-investigate/tests/fixtures/CWE-1004/README.md

(dry-run — no files written. Re-run without --dry-run to apply.)
```

See [Authoring Rules](../howto/authoring-rules.md) for the full workflow.

## 11. 🟢 Shift-left at PR time (`scan-plan`)

You don't have to wait until something is deployed to find weaknesses.
`scan-plan` runs the same scanner against the JSON output of `terraform plan`,
so you can gate pull requests **before any infrastructure is created**.

```bash
# Take a Terraform plan that intentionally provisions a misconfigured SQL DB...
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/sqli-plan.json
```

```text
Found 9 finding(s):
  [High] CWE-89 — SQL Database threat detection disabled on azurerm_mssql_database.example (azurerm_mssql_database)
      evidence: SQL threat detection not enabled — SQL injection risk
      remediation: Enable Advanced Threat Protection on the SQL Database.
  [High] CWE-313 — SQL Database cleartext storage on disk on azurerm_mssql_database.example (azurerm_mssql_database)
      evidence: Database data may be stored in cleartext on disk
      remediation: Enable Transparent Data Encryption on the database.
  [High] CWE-566 — CWE-566: SQLDatabase directly accessible bypassing app layer on azurerm_mssql_database.example (azurerm_mssql_database)
      evidence: start_ip not set (expected "10.0.0.1")
      remediation: Set firewall_rules.start_ip to the secure value matching terrain hardening for CWE-566.
  ... (6 Medium-severity findings omitted for brevity)
```

The default `--fail-on high` makes the command exit `2` whenever a finding meets
or exceeds the threshold, so it cleanly fails a CI step. A clean plan exits `0`:

```bash
powderfinger scan-plan crates/pf-cli/tests/fixtures/tfplan/clean-plan.json
# → "No findings — plan is clean." (exit 0)
```

Other formats are emitted with `--format`:

| Format              | Use case                                                    |
|---------------------|-------------------------------------------------------------|
| `text`              | Human-readable (default)                                    |
| `json`              | Machine-readable for downstream tooling                     |
| `sarif`             | Upload to GitHub Code Scanning (`github/codeql-action/upload-sarif`) |
| `github-pr-comment` | Markdown table you can post with `gh pr comment --body-file -` |

A drop-in GitHub Actions workflow lives at
`.github/workflows/example-pf-scan-plan.yml.example`. See
[Shift-Left at PR Time](../howto/shift-left-pr-time.md) for the full how-to.

## 12. 🟢 Shift-left at deploy time (`serve`)

For changes that bypass your CI gate (manual portal edits, ARM templates from
other teams, drift), Powderfinger can run as a service in your tenant and
react to deployment events in real time.

`powderfinger serve` is an HTTP webhook that:

1. Subscribes to Azure Event Grid `Microsoft.Resources.ResourceWriteSuccess` events
2. Fetches the newly-provisioned resource from ARM
3. Runs the same scanner used by `investigate` and `scan-plan`
4. Publishes findings as `Microsoft.Security/assessments` so they show up in
   Microsoft Defender for Cloud alongside Microsoft's own checks

```bash
$ powderfinger serve --help
Run the deploy-time shift-left HTTP webhook server (Event Grid → Defender)

Usage: powderfinger serve [OPTIONS] --bind <BIND> --subscription <SUBSCRIPTION>

Options:
      --bind <BIND>                                Bind address, e.g. 0.0.0.0:8080
      --subscription <SUBSCRIPTION>                Subscription ID this server is scoped to
      --arm-endpoint <ARM_ENDPOINT>                ARM endpoint (override for sovereign clouds) [default: https://management.azure.com]
      --assessments-api-version <API_VERSION>      Microsoft.Security/assessments API version [default: 2021-06-01]
      --otel-endpoint <OTEL_ENDPOINT>              OTEL collector endpoint (e.g., http://localhost:4317)
      --dry-run                                    Log assessment payloads instead of PUT-ing them
```

A reference Bicep template (`examples/shift-left/main.bicep`) deploys it as a
Function App with managed identity, an Event Grid system topic on the target
subscription, and Application Insights — see
[Deploy-Time Shift-Left](../howto/shift-left-deploy-time.md).

The result: a customer changes `supportsHttpsTrafficOnly = false` on a storage
account at 14:03; by 14:03:30 the corresponding **CWE-319 cleartext
transmission** assessment is `Unhealthy` in Defender for Cloud, no nightly
scan required.

## 13. Optional: live Azure deploy

> **Cost gate:** This actually provisions Azure resources. Use a non-prod
> subscription with a low spending cap. Always destroy after the demo.

Powderfinger supports a pre-flight cost estimator and a `--max-cost` flag so
you can never accidentally exceed a budget — see
[Cost Governance](../howto/cost-governance.md).

```bash
az login
cd /tmp/pf-demo/cwe-89
terraform apply -auto-approve
# ... run your investigation ...
terraform destroy -auto-approve
```

## 14. 🔵 Attack path visualization and choke points

After investigation, visualize how findings chain together:

```bash
# Generate attack path graph from CWE killchain
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot \
  | dot -Tpng -o graph.png

# Generate interactive SARIF dashboard with attack path view
powderfinger report dashboard findings.sarif -o dashboard.html --open
```

The choke-point report identifies remediation priorities — resources sitting on
multiple attack paths. Fix the top choke point to collapse the most chains.

See [Visualize Attack Paths and Choke Points](attack-paths-choke-points.md)
for the full tutorial.

## 15. 🔵 Gating on agent success (`--require-agentic`)

In CI, use `--require-agentic` to fail the build when too many agents error out:

```bash
powderfinger investigate run $TENANT_ID --require-agentic 80
# → Exits non-zero if fewer than 80% of agents succeed
```

This ensures silent agent failures don't go unnoticed. See
[Agentic Failure Visibility](../concepts/agentic-failure-visibility.md).

## Deeper dive

- [All Features End-to-End](all-features-end-to-end.md) — every CLI command in one tutorial
- [Attack Paths & Choke Points](attack-paths-choke-points.md) — interactive visualization deep-dive
- [Runtime Threats](runtime-threats.md) — Activity-Log + Sign-in-Log threat hunting
- [Self-Improvement](self-improvement.md) — gym climbing in depth
- [Getting Started](getting-started.md) — quick-start guide

## Where to next

- [Generate Killchains](../howto/generate-killchain.md) — chained CWE deploys
- [Investigate a Tenant](../howto/investigate-tenant.md) — full investigate path
- [Visualize Attack Paths](../howto/visualize-attack-paths.md) — graph and choke-point analysis
- [Runtime Threat Detection](../howto/runtime-threat-detection.md) — Activity Log streaming how-to
- [Agentic Failure Visibility](../concepts/agentic-failure-visibility.md) — `--require-agentic` CI gate
- [Shift-Left at PR Time](../howto/shift-left-pr-time.md) — gate Terraform plans in CI
- [Deploy-Time Shift-Left](../howto/shift-left-deploy-time.md) — Event Grid → Defender webhook
- [Detect Killchains in Findings](../howto/detect-chains.md) — correlator deep-dive
- [Cross-Run Memory](../howto/cross-run-memory.md) — investigations that learn from prior runs
- [Continuous Validation](../howto/continuous-validation.md) — scheduled re-investigation with delta reports
- [OTel Agent Metrics](../reference/otel-metrics.md) — performance observability
