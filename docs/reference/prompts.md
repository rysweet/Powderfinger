# Prompt Templates

All LLM prompt copy used by Powderfinger lives in the top-level `prompts/`
directory, not embedded as string literals in Rust code. This separation
lets prompt engineers edit prompts without touching Rust, makes prompt
changes show up clearly in `git log` and PR diffs, and keeps the code
focused on logic.

## How it works

The `pf-prompts` crate (`crates/pf-prompts/`) embeds every file from
`prompts/` into the binary at compile time using `include_str!`. Code
loads a prompt by its name (file stem, no `.md` extension):

```rust
let body: &'static str = pf_prompts::must_load("investigation-user-prompt");
// or, fallible:
if let Some(body) = pf_prompts::load("optional-prompt") { ... }
```

Because lookup is `match`-based on a static string, missing prompts
fail at the panic call (for `must_load`) or return `None` (for `load`),
not at runtime filesystem access.

To list every known prompt name:

```rust
for name in pf_prompts::ALL_NAMES { ... }
```

## Catalogue

| Name | File | Loaded by |
|---|---|---|
| `investigation-user-prompt` | `prompts/investigation-user-prompt.md` | `pf-agent::executor_parsing::build_user_prompt` (header before the resource sample dump) |
| `findings-output-schema` | `prompts/findings-output-schema.md` | `pf-agent::executor::InvestigationAgent::build_system_prompt` (appended to the agent card system prompt) |
| `remediation-hcl-generation-header` | `prompts/remediation-hcl-generation-header.md` | `pf-cli::remediate_propose_cmd::build_prompt` (opening instructions before target CWE block) |
| `remediation-hcl-generation-footer` | `prompts/remediation-hcl-generation-footer.md` | `pf-cli::remediate_propose_cmd::build_prompt` (closing instruction after exemplar list) |

## Adding a new prompt

1. Create `prompts/<name>.md` with the prompt body.
2. Add an arm to the `match` in `crates/pf-prompts/src/lib.rs::load`
   pointing to the file via `include_str!`.
3. Append the name to `ALL_NAMES`.
4. Add a smoke test in `pf-prompts/src/lib.rs#[cfg(test)] mod tests`
   asserting required substrings appear.
5. Update this catalogue.

## Note on agent system prompts

Investigation agent **system prompts** are loaded from
`agents/<name>.md` (the agent cards, see `pf-agent/src/card.rs`). The
agent-card markdown is its own externalized format and predates the
`prompts/` directory. The `prompts/` directory is for prompt
**fragments** that code stitches together at runtime — it is not a
replacement for agent cards.
