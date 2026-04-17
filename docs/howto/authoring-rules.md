# Authoring new terrain + scanner rules

Powderfinger ships with a scaffolder that generates a matched pair of
**terrain rule** (vulnerable Terraform template) and **scanner rule**
(runtime detection) for a CWE. This is the recommended path when you need to
expand coverage for a new weakness.

## TL;DR

```bash
# 1. See what's already covered
powderfinger rule list

# 2. Pick a CWE and scaffold it
powderfinger rule new CWE-611 --resource web_app \
    --description "XXE via XML external entities" \
    --severity high --dry-run

# 3. Re-run without --dry-run to write files
powderfinger rule new CWE-611 --resource web_app \
    --description "XXE via XML external entities" --severity high

# 4. Fill in TODOs the scaffolder leaves for you, then test
cargo test -p pf-terrain -p pf-investigate
cargo fmt && cargo clippy -- -D warnings
```

## What the scaffolder produces

Given `rule new CWE-NNN --resource <type>` the tool writes:

| File                                                              | Purpose                                          |
|-------------------------------------------------------------------|--------------------------------------------------|
| `crates/pf-terrain/src/rules/catalog/ext*.rs`                     | New `fn cwe_NNN() -> TerrainRule` + match arm    |
| `crates/pf-terrain/src/rules/mod.rs`                              | `CWE-NNN` appended to `supported_cwes()`         |
| `crates/pf-investigate/src/scanner_rules_gap*.rs`                 | New `ScanRule { … }` entry                       |
| `crates/pf-investigate/tests/fixtures/CWE-NNN/positive.json`      | Vulnerable fixture (stub)                        |
| `crates/pf-investigate/tests/fixtures/CWE-NNN/negative.json`      | Hardened fixture (stub)                          |
| `crates/pf-investigate/tests/fixtures/CWE-NNN/README.md`          | Short how-to for the fixtures                    |

### File selection

Both the terrain and scanner appenders follow the same rule:
**pick the smallest file in the target directory whose line count ≤ 380.**
This keeps individual rule modules under the 400-LOC cap the project enforces
(see `AGENTS.md`). If all files exceed that budget the scaffolder fails with
an actionable message — at that point you create a new `extNN.rs` or
`scanner_rules_gap_foo.rs` by hand and register it in the mod list.

### TODO markers

The generated snippets contain clearly labeled `TODO_property`,
`TODO_weak_value`, and `TODO_secure_value` placeholders. Leaving them in
compiles but produces no useful behavior — the post-scaffold checklist
printed by the CLI is your follow-up list.

## Subcommand reference

```
powderfinger rule new <CWE_ID> --resource <resource_type>
                               [--description "…"]
                               [--severity critical|high|medium|low]
                               [--dry-run]
                               [--force]
```

* `--dry-run` prints the exact file edits and creates without touching disk.
  Use this first — it gives you the path of every file the scaffolder will
  modify and the exact LOC after insertion.
* `--force` allows re-scaffolding a CWE that already has a terrain or scanner
  rule. The default is to fail so you don't silently duplicate coverage.

```
powderfinger rule list
```

Prints a table of every CWE known to the catalog, with ✓ marks for terrain,
scanner, and agent-detectable coverage, plus a tier summary and a short
"next targets" prompt that suggests the lowest-numbered catalog-only CWEs.

## Resource types

Accepts kebab, snake, or Pascal case — `web-app`, `web_app`, and `WebApp`
all resolve to the same `AzureResourceType::WebApp`. The full list mirrors
`pf_types::resource::AzureResourceType`. If you pass something not in the
table you'll get `unknown resource type: …` and a non-zero exit.

## Verifying end-to-end

After filling in the TODOs:

1. `cargo test -p pf-terrain` — confirms your new terrain rule's
   `supported_cwes_no_duplicates` and related tests still pass.
2. `cargo test -p pf-investigate` — runs scanner rule tests and will
   pick up any new fixtures wired into `scanner_rules_tests.rs`.
3. `powderfinger cwe-coverage | grep CWE-NNN` — confirms both tiers
   register. The coverage report is computed dynamically from
   `supported_cwes()` and `default_rules()`, so no separate update step is
   required.
4. `cargo fmt && cargo clippy -- -D warnings` — the repo's CI gates.

## Design notes

The scaffolder lives in the `pf-rule-scaffold` crate. All IO happens in
`ScaffoldPlan::apply`; everything else is pure string transformation and is
exhaustively unit-tested in `crates/pf-rule-scaffold/src/snippet.rs`. An
integration test in `crates/pf-rule-scaffold/tests/dry_run.rs` synthesizes a
minimal fake workspace, runs a dry-run for CWE-94, and asserts each
generated file parses with `syn::parse_file` — this guarantees the snippets
are always syntactically valid Rust, catching template drift at test time.
