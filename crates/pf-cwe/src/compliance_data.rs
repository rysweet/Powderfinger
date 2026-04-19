//! CWE → Compliance framework mapping (#221).
//!
//! Maps CWE IDs to relevant compliance controls across frameworks.
//! SEC-COMP-3: Uses only control IDs and generic titles (no CIS copyrighted text).

use pf_types::compliance::ComplianceMapping;

/// Look up compliance controls for a given CWE ID.
///
/// Returns an empty ComplianceMapping for unmapped CWEs.
pub fn compliance_for_cwe(cwe_id: &str) -> ComplianceMapping {
    let normalized = normalize_cwe_id(cwe_id);
    let _ = normalized;
    // Stub: full mapping table to be populated during implementation
    ComplianceMapping::new()
}

/// Check if a CWE has compliance mappings.
pub fn has_compliance_mapping(cwe_id: &str) -> bool {
    !compliance_for_cwe(cwe_id).is_empty()
}

/// Get all CWE IDs that have compliance mappings.
pub fn mapped_cwe_ids() -> Vec<&'static str> {
    // Stub: to be populated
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
#[path = "compliance_data_tests.rs"]
mod compliance_data_tests;
