# Remediation Learning — History DB + LLM Proposer

This how-to shows how to use Powderfinger's remediation-learning features:

1. Every `remediate` run logs before/after deltas + the applied HCL into a
   local SQLite database at `~/.powderfinger/remediation-history.db`.
2. `remediate stats` summarises success rates per CWE and per template.
3. `remediate propose <CWE>` uses the LLM and the existing template library
   to draft a new `remediation.tf` for a CWE that isn't yet covered.

## Prerequisites

- Powderfinger CLI built (`cargo build --release -p pf-cli`).
- At least one prior `investigate` or `deploy` run under `./output/` for the
  `remediate run` step.
- For `propose`: valid RustyClawd credentials (Copilot or Anthropic). The
  CLI reuses `pf_agent::executor::build_rustyclawd_client`, so any env var
  that works for `investigate` works here — typically
  `ANTHROPIC_API_KEY` or a GitHub Copilot token.

## 1. Record a remediation run

```bash
powderfinger remediate run abc123 --output-dir ./output
```

What happens:

- Findings are loaded from `./output/<CWE>-abc123/findings.json`.
- `remediation.tf` is generated and applied (if `terraform` is on `PATH`).
- A row is inserted into `runs` and the HCL is deduplicated into `templates`,
  keyed by SHA-256 hash.

The DB lives at `~/.powderfinger/remediation-history.db` by default; override
with `--db <path>` on the `stats` subcommand (runs always write to the
default location).

### Schema

```sql
CREATE TABLE runs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp         TEXT    NOT NULL,   -- RFC3339 UTC
    run_id            TEXT    NOT NULL,
    cwe_id            TEXT    NOT NULL,
    before_count      INTEGER NOT NULL,
    after_count       INTEGER NOT NULL,
    terraform_applied INTEGER NOT NULL,
    template_hash     TEXT    NOT NULL
);
CREATE TABLE templates (
    hash       TEXT PRIMARY KEY,
    cwe_id     TEXT NOT NULL,
    hcl        TEXT NOT NULL,
    created_at TEXT NOT NULL
);
```

A run is counted as **successful** when `after_count < before_count`.

## 2. Inspect learning progress

```bash
# Table view, all CWEs
powderfinger remediate stats

# Filter + JSON for dashboards
powderfinger remediate stats --cwe CWE-89 --format json
```

The table view shows, per CWE: total runs, successful runs, success rate,
average before/after finding counts, and how many distinct templates have
been tried. A second block breaks results down by template hash so you can
spot templates that regress over time.

## 3. Propose a template for an uncovered CWE

Target any CWE that isn't in the hardcoded table in
`pf_workflow::remediation::plan_remediation`:

```bash
powderfinger remediate propose CWE-352
```

What happens:

1. The target CWE is fetched from the embedded graph + terrain rules.
2. The proposer ranks the 10 built-in exemplars by
   category match (+3), Azure-resource overlap (+1 per type), and
   parent/child relation (+2).
3. The top-3 exemplars are pasted into a prompt alongside the target's
   terrain description, and the LLM is asked for a `remediation.tf` snippet.
4. The reply is written to
   `crates/pf-workflow/src/remediation_proposals/<CWE>.tf` with a header
   listing the exemplars used.
5. The file is printed to stdout for review. Pass `--edit` to open `$EDITOR`
   instead.

Override the destination with `--output my-proposal.tf`.

### Review checklist

Before copying a proposal into `remediation.tf` or the hardcoded table:

- Run `terraform fmt` and `terraform validate` on the snippet.
- Confirm it uses `azurerm` resource types you already support.
- Commit the file under `remediation_proposals/` even if you reject it —
  keeping proposals in version control helps the next run learn.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `POWDERFINGER_MODEL` | Override the LLM model name (default `claude-sonnet-4`). |
| `ANTHROPIC_API_KEY` / Copilot creds | Used by RustyClawd to authenticate. |
| `EDITOR` | When `--edit` is passed, the proposal file is opened with this. |

## Troubleshooting

- **`no exemplar templates available`** — the embedded probe list is empty.
  Ensure the `pf-workflow` crate is built with the default feature set.
- **`CWE-XXX already has a hardcoded remediation template`** — the CWE is
  covered by `plan_remediation`; nothing to propose.
- **`LLM client unavailable`** — no Copilot/Anthropic credentials in the
  environment. Export one of the keys listed above.
