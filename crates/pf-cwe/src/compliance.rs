//! Compliance lookup API — maps CWEs to framework controls and vice versa.

use pf_types::compliance::{
    ComplianceFramework, ComplianceMapping, ComplianceSummary, ControlDetail,
};

use crate::compliance_data::{COMPLIANCE_MAP, FRAMEWORK_TO_CWES};

/// Return all compliance mappings for a given CWE ID.
///
/// Returns an empty slice if the CWE has no compliance mappings.
pub fn compliance_for_cwe(cwe_id: &str) -> Vec<ComplianceMapping> {
    COMPLIANCE_MAP.get(cwe_id).cloned().unwrap_or_default()
}

/// Return all CWE IDs mapped to a given compliance framework.
pub fn cwes_for_framework(framework: &ComplianceFramework) -> Vec<String> {
    FRAMEWORK_TO_CWES
        .get(framework)
        .cloned()
        .unwrap_or_default()
}

/// Build a compliance summary for a given framework from a set of finding CWE IDs.
pub fn summarize_compliance(
    framework: &ComplianceFramework,
    finding_cwe_ids: &[String],
) -> ComplianceSummary {
    let all_cwes = cwes_for_framework(framework);

    // Group by control_id
    let mut control_map: std::collections::BTreeMap<String, ControlDetail> =
        std::collections::BTreeMap::new();

    for cwe_id in finding_cwe_ids {
        let mappings = compliance_for_cwe(cwe_id);
        for m in mappings {
            if m.framework != *framework {
                continue;
            }
            let detail = control_map
                .entry(m.control_id.clone())
                .or_insert_with(|| ControlDetail {
                    control_id: m.control_id.clone(),
                    control_title: m.control_title.clone(),
                    framework: framework.clone(),
                    finding_count: 0,
                    cwe_ids: vec![],
                });
            detail.finding_count += 1;
            if !detail.cwe_ids.contains(cwe_id) {
                detail.cwe_ids.push(cwe_id.clone());
            }
        }
    }

    let controls: Vec<ControlDetail> = control_map.into_values().collect();
    let controls_with_findings = controls.iter().filter(|c| c.finding_count > 0).count();

    ComplianceSummary {
        framework: framework.clone(),
        total_controls_mapped: all_cwes.len(),
        controls_with_findings,
        controls,
    }
}

#[cfg(test)]
#[path = "compliance_tests.rs"]
mod tests;
