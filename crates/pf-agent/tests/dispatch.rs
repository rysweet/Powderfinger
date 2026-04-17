//! Integration tests for CWE → agent-card dispatch with auto-generated
//! fallback.
//!
//! These verify that when `InvestigationAgent` is asked to handle a CWE
//! that is **not** covered by any handcrafted specialist, dispatch falls
//! back to `agents/generated/<cwe-id>.md` produced by the
//! `promote-rules` tool.

use pf_agent::card::AgentCard;
use std::path::Path;

fn repo_agents_dir() -> &'static Path {
    // tests run from the crate dir: crates/pf-agent/
    Path::new("../../agents")
}

#[test]
fn generated_fallback_loads_when_no_handcrafted_match() {
    // CWE-89 (SQL injection) has no handcrafted specialist card in
    // agents/*.md, so dispatch must pick up the generated fallback.
    let handcrafted = AgentCard::load_all(repo_agents_dir()).expect("load handcrafted agents");
    let card = AgentCard::for_cwe_with_fallback(repo_agents_dir(), "CWE-89", &handcrafted)
        .expect("fallback lookup")
        .expect("generated card for CWE-89 must exist");

    assert_eq!(card.name, "cwe-89");
    assert!(card.role.contains("CWE-89"));
    assert!(card.system_prompt.contains("Signals to Check"));
    assert!(card.system_prompt.contains("Confirmation Steps"));
}

#[test]
fn generated_fallback_returns_none_for_missing_cwe() {
    let handcrafted = AgentCard::load_all(repo_agents_dir()).expect("load handcrafted agents");
    // CWE-99999 is intentionally absent — generator never emitted it.
    let card = AgentCard::for_cwe_with_fallback(repo_agents_dir(), "CWE-99999", &handcrafted)
        .expect("fallback lookup must not error for missing CWE");
    assert!(
        card.is_none(),
        "expected None for CWE-99999, got {:?}",
        card.map(|c| c.name)
    );
}

#[test]
fn generated_catalog_covers_expected_cwe_volume() {
    // Sanity check: the generator must have produced roughly one card
    // per scanner CWE. The exact number moves with scanner rules, but
    // anything under 200 means promote-rules has not been re-run after
    // adding new rules.
    let generated_dir = repo_agents_dir().join("generated");
    let count = std::fs::read_dir(&generated_dir)
        .expect("agents/generated dir exists")
        .flatten()
        .filter(|e| {
            e.path()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("cwe-") && n.ends_with(".md"))
        })
        .count();
    assert!(
        count >= 200,
        "expected ≥200 generated agent cards, found {count}"
    );
}
