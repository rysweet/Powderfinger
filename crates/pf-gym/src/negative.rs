//! Negative case generation — hardened terrain rules as false-positive tests.

use pf_terrain::planner::TerrainPlanner;
use pf_terrain::rules::supported_cwes;
use pf_types::resource::{Resource, ResourcePlan};
use serde::{Deserialize, Serialize};

/// A hardened resource plan — all misconfigs replaced with secure values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardenedCase {
    pub cwe_id: String,
    pub original_plan: ResourcePlan,
    pub hardened_plan: ResourcePlan,
    pub remediation_count: usize,
}

/// Generate hardened (negative) cases from terrain rules.
pub fn generate_hardened_cases(cwe_ids: &[&str]) -> Vec<HardenedCase> {
    let planner = TerrainPlanner::new();
    let mut cases = Vec::new();

    for cwe_id in cwe_ids {
        let plan = planner.plan_for_cwe(cwe_id);
        if plan.resources.is_empty() {
            continue;
        }

        let (hardened, count) = harden_plan(&plan);
        if count > 0 {
            cases.push(HardenedCase {
                cwe_id: cwe_id.to_string(),
                original_plan: plan,
                hardened_plan: hardened,
                remediation_count: count,
            });
        }
    }

    cases
}

/// Generate hardened cases for all supported CWEs.
pub fn generate_all_hardened_cases() -> Vec<HardenedCase> {
    let cwes = supported_cwes();
    let cwe_refs: Vec<&str> = cwes.to_vec();
    generate_hardened_cases(&cwe_refs)
}

/// Harden a resource plan by replacing all vulnerable values with secure ones.
fn harden_plan(plan: &ResourcePlan) -> (ResourcePlan, usize) {
    let mut hardened = plan.clone();
    let mut count = 0;

    for resource in &mut hardened.resources {
        count += harden_resource(resource);
    }

    for spec in &mut hardened.misconfig_specs {
        if spec.vulnerable_value != spec.secure_value {
            spec.vulnerable_value = spec.secure_value.clone();
            count += 1;
        }
    }

    (hardened, count)
}

/// Replace vulnerable configs with secure values in a resource.
fn harden_resource(resource: &mut Resource) -> usize {
    let mut count = 0;
    for misconfig in &mut resource.intentional_misconfigs {
        if misconfig.vulnerable_value != misconfig.secure_value {
            misconfig.vulnerable_value = misconfig.secure_value.clone();
            count += 1;
        }
    }
    count
}

/// Summary of negative corpus coverage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegativeCorpusSummary {
    pub total_cwes_attempted: usize,
    pub total_cases_generated: usize,
    pub total_remediations: usize,
    pub cwes_with_cases: Vec<String>,
}

pub fn corpus_summary(cases: &[HardenedCase]) -> NegativeCorpusSummary {
    NegativeCorpusSummary {
        total_cwes_attempted: supported_cwes().len(),
        total_cases_generated: cases.len(),
        total_remediations: cases.iter().map(|c| c.remediation_count).sum(),
        cwes_with_cases: cases.iter().map(|c| c.cwe_id.clone()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::resource::Misconfiguration;

    #[test]
    fn test_harden_misconfig() {
        let mut misconfig = Misconfiguration {
            name: "test".into(),
            description: "test misconfig".into(),
            setting: "https_only".into(),
            vulnerable_value: serde_json::json!(false),
            secure_value: serde_json::json!(true),
            cwe_ids: vec!["CWE-319".into()],
        };

        assert_ne!(misconfig.vulnerable_value, misconfig.secure_value);
        misconfig.vulnerable_value = misconfig.secure_value.clone();
        assert_eq!(misconfig.vulnerable_value, misconfig.secure_value);
    }

    #[test]
    fn test_generate_hardened_cases() {
        let cases = generate_hardened_cases(&["CWE-532", "CWE-327", "CWE-89"]);
        assert!(
            !cases.is_empty(),
            "Should generate at least one hardened case"
        );
        for case in &cases {
            assert!(case.remediation_count > 0);
        }
    }

    #[test]
    fn test_corpus_summary() {
        let cases = generate_hardened_cases(&["CWE-532", "CWE-327"]);
        let summary = corpus_summary(&cases);
        assert!(summary.total_cases_generated > 0);
        assert!(summary.total_remediations > 0);
    }
}
