# Generated Investigation Agent Cards

This directory is **auto-generated**. Do not hand-edit individual `cwe-*.md`
files — your changes will be overwritten the next time the generator runs.

## What's in here

One markdown agent card per CWE currently covered by the static scanner in
`crates/pf-investigate`. Each card contains:

- **Role / CWE / severity** — highest severity observed across all rules
  for that CWE.
- **Azure resources to inspect** — the union of `resource_type_patterns`
  declared by every rule for the CWE.
- **Signals to check** — a list of property-level checks (name + the
  "vulnerable when" condition) derived from each `ScanRule`'s
  `PropertyCheck`.
- **Confirmation steps** — a deterministic recipe the agent should follow
  to confirm or refute the weakness.
- **Links** — back to the Powderfinger catalog, the terrain rule source
  files, and the upstream MITRE CWE page.

An `INDEX.md` file at the top of the directory lists every generated card.

## Why auto-generate?

The handcrafted specialist agents under `agents/*.md` cover roughly 23 CWEs
— the ones that needed bespoke reasoning. The scanner catalog has grown to
cover ~230 CWEs. Rather than duplicate that metadata by hand, the
`promote-rules` tool reads the scanner rule registry directly and emits a
card for every CWE. This guarantees the two tiers (static scanner + LLM
investigation agents) stay in sync.

## How dispatch uses these

`pf-agent` exposes `AgentCard::for_cwe_with_fallback(agents_dir, cwe_id, handcrafted)`
which:

1. Checks whether any handcrafted card already claims this CWE. If so,
   it returns `None` (keep the handcrafted specialist).
2. Otherwise loads `agents/generated/<cwe-lower>.md` and returns it, so
   the investigation orchestrator uses the generated card as the agent's
   system prompt.

The integration test lives in `crates/pf-agent/tests/dispatch.rs`.

## How to regenerate

```bash
# Option 1 — Makefile
make promote-rules

# Option 2 — Cargo alias
cargo promote-rules

# Option 3 — raw cargo run
cargo run -p promote-rules -- --out agents/generated
```

The generator is **deterministic**: rules are grouped by CWE in a
`BTreeMap` and sorted by title within each card, so running the tool
twice on unchanged sources produces a byte-identical diff.

After regenerating, commit the result:

```bash
git add agents/generated
git commit -m "chore(agents): regenerate auto-promoted CWE cards"
```

## Source of truth

The data flows one-way:

```
crates/pf-investigate/src/scanner_rules*.rs   (ScanRule definitions)
             │
             ▼
     promote-rules (tools/promote-rules)
             │
             ▼
     agents/generated/cwe-*.md
```

To change a generated card, edit the underlying `ScanRule` and re-run the
generator.
