//! Compile-time embedded LLM prompt templates.
//!
//! All prompt text used to drive LLM calls is stored in the top-level
//! `prompts/` directory and embedded into the binary at build time via
//! `include_str!`. This keeps prompt copy out of code so it can be
//! reviewed, version-controlled, and edited by non-Rust contributors.
//!
//! See `docs/reference/prompts.md` for the catalogue of prompts and
//! their callers.

/// Look up a prompt by name. Returns `None` if the name is unknown.
///
/// Names map to files under `prompts/<name>.md` (without the `.md`
/// extension). Lookup is `match`-based rather than filesystem so the
/// binary stays self-contained.
pub fn load(name: &str) -> Option<&'static str> {
    match name {
        "investigation-user-prompt" => Some(include_str!(
            "../../../prompts/investigation-user-prompt.md"
        )),
        "findings-output-schema" => {
            Some(include_str!("../../../prompts/findings-output-schema.md"))
        }
        "remediation-hcl-generation-header" => Some(include_str!(
            "../../../prompts/remediation-hcl-generation-header.md"
        )),
        "remediation-hcl-generation-footer" => Some(include_str!(
            "../../../prompts/remediation-hcl-generation-footer.md"
        )),
        _ => None,
    }
}

/// Look up a prompt by name. Panics if the name is unknown — use this
/// when the prompt name is a static string controlled by the caller
/// and a missing prompt would indicate a bug, not a runtime condition.
pub fn must_load(name: &str) -> &'static str {
    load(name).unwrap_or_else(|| panic!("unknown prompt template: {name}"))
}

/// All known prompt template names. Useful for tests and the
/// `docs/reference/prompts.md` catalogue.
pub const ALL_NAMES: &[&str] = &[
    "investigation-user-prompt",
    "findings-output-schema",
    "remediation-hcl-generation-header",
    "remediation-hcl-generation-footer",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_name_loads() {
        for name in ALL_NAMES {
            let body = load(name).unwrap_or_else(|| panic!("prompt {name} missing"));
            assert!(!body.is_empty(), "prompt {name} is empty");
        }
    }

    #[test]
    fn investigation_prompt_mentions_azure() {
        assert!(must_load("investigation-user-prompt").contains("Azure tenant"));
    }

    #[test]
    fn findings_schema_lists_required_fields() {
        let s = must_load("findings-output-schema");
        for field in ["cwe_id", "title", "severity", "resource_id"] {
            assert!(s.contains(field), "schema missing field {field}");
        }
    }

    #[test]
    fn remediation_header_and_footer_pair() {
        let h = must_load("remediation-hcl-generation-header");
        let f = must_load("remediation-hcl-generation-footer");
        assert!(h.contains("Terraform"));
        assert!(f.contains("hcl"));
    }

    #[test]
    fn unknown_name_returns_none() {
        assert!(load("does-not-exist").is_none());
    }

    #[test]
    #[should_panic(expected = "unknown prompt template")]
    fn must_load_panics_on_unknown() {
        let _ = must_load("does-not-exist");
    }
}
