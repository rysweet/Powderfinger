//! CWE → MITRE ATT&CK technique mapping (#218).
//!
//! Provides lookup from CWE IDs to relevant ATT&CK techniques.
//! Hand-curated for the 249 core CWEs (STIX import is follow-up work).

use pf_types::attack::AttackTechnique;

/// Look up ATT&CK techniques for a given CWE ID.
///
/// Returns an empty vec for unmapped CWEs.
pub fn techniques_for_cwe(cwe_id: &str) -> Vec<AttackTechnique> {
    let normalized = normalize_cwe_id(cwe_id);
    // Stub: full mapping table to be populated during implementation.
    // Currently returns empty for all CWEs — tests will fail until populated.
    let _ = normalized;
    vec![]
}

/// Check if a CWE has ATT&CK mappings.
pub fn has_attack_mapping(cwe_id: &str) -> bool {
    !techniques_for_cwe(cwe_id).is_empty()
}

/// Get all mapped CWE IDs.
pub fn mapped_cwe_ids() -> Vec<&'static str> {
    // Stub: to be populated during implementation
    vec![]
}

fn normalize_cwe_id(cwe_id: &str) -> String {
    if cwe_id.starts_with("CWE-") {
        cwe_id.to_string()
    } else {
        format!("CWE-{cwe_id}")
    }
}

#[cfg(test)]
#[path = "attack_mapping_tests.rs"]
mod attack_mapping_tests;
