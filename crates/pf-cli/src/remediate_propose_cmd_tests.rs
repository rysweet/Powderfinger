//! Tests for [`crate::remediate_propose_cmd`]. Split out to keep the
//! command module under the 400-line workspace cap.

#![cfg(test)]

use crate::remediate_propose_cmd::{
    Exemplar, build_prompt, default_output_path, discover_exemplars, extract_hcl, rank_exemplars,
    similarity_score, validate_cwe_id,
};
use pf_cwe::{CweCatalog, CweEntry};

fn catalog_with(a: CweEntry, b: CweEntry) -> CweCatalog {
    let mut c = CweCatalog::new();
    c.insert(a);
    c.insert(b);
    c
}

#[test]
fn discover_exemplars_returns_known_cwes() {
    let ex = discover_exemplars();
    let ids: Vec<&str> = ex.iter().map(|e| e.cwe_id.as_str()).collect();
    assert!(ids.contains(&"CWE-89"));
    assert!(ids.contains(&"CWE-284"));
    assert!(ex.iter().all(|e| !e.hcl.trim().is_empty()));
}

#[test]
fn similarity_score_rewards_category_and_resource_overlap() {
    let mut target = CweEntry::new("CWE-100", "x", "y");
    target.category = Some("crypto".into());
    target.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
    let mut ex = CweEntry::new("CWE-326", "x", "y");
    ex.category = Some("crypto".into());
    ex.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
    assert_eq!(similarity_score(&target, &ex), 4);
    let mut unrelated = CweEntry::new("CWE-999", "x", "y");
    unrelated.category = Some("authentication".into());
    assert_eq!(similarity_score(&target, &unrelated), 0);
}

#[test]
fn rank_exemplars_skips_target_and_picks_top_n() {
    let mut target = CweEntry::new("CWE-500", "x", "y");
    target.category = Some("access-control".into());
    target.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
    let mut ex284 = CweEntry::new("CWE-284", "x", "y");
    ex284.category = Some("access-control".into());
    ex284.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
    let catalog = catalog_with(target.clone(), ex284);
    let pool = vec![
        Exemplar {
            cwe_id: "CWE-284".into(),
            resource_type: "x".into(),
            hcl: "h".into(),
        },
        Exemplar {
            cwe_id: "CWE-500".into(),
            resource_type: "x".into(),
            hcl: "h".into(),
        },
    ];
    let ranked = rank_exemplars(&target, &pool, &catalog, 3);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].cwe_id, "CWE-284");
}

#[test]
fn extract_hcl_strips_code_fence() {
    let txt = "sure!\n```hcl\nresource \"x\" \"y\" {}\n```\nthanks";
    assert_eq!(extract_hcl(txt), "resource \"x\" \"y\" {}");
    let plain = "resource \"x\" \"y\" {}";
    assert_eq!(extract_hcl(plain), plain);
}

#[test]
fn validate_cwe_id_rejects_bogus() {
    assert!(validate_cwe_id("CWE-89").is_ok());
    assert!(validate_cwe_id("89").is_err());
    assert!(validate_cwe_id("CWE-ABC").is_err());
}

#[test]
fn build_prompt_contains_exemplars_and_target_id() {
    let mut t = CweEntry::new("CWE-100", "Foo", "Bar");
    t.category = Some("crypto".into());
    let ex = vec![Exemplar {
        cwe_id: "CWE-326".into(),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        hcl: "resource \"demo\" \"d\" {}".into(),
    }];
    let p = build_prompt(&t, &ex);
    assert!(p.contains("CWE-100"));
    assert!(p.contains("CWE-326"));
    assert!(p.contains("resource \"demo\""));
}

#[test]
fn default_output_path_lives_in_workflow_crate() {
    let p = default_output_path("CWE-500");
    assert!(
        p.ends_with("crates/pf-workflow/src/remediation_proposals/CWE-500.tf")
            || p.ends_with("remediation_proposals/CWE-500.tf")
    );
}
