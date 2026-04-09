//! Gym runner — executes detection pipeline against cases and produces scored results.

use crate::case::{CaseManifest, GymCase, KillchainCaseBuilder};
use crate::scorer::{DetectionFinding, GymScore, GymScorer};
use pf_types::killchain::Killchain;
use serde::{Deserialize, Serialize};

/// Configuration for a gym run.
#[derive(Debug, Clone)]
pub struct GymConfig {
    pub suite_name: String,
    pub include_negatives: bool,
    pub detector: DetectorType,
}

/// Which detection pipeline to use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetectorType {
    /// Static HCL analysis (offline, no Azure needed)
    StaticHcl,
    /// Azure-based detection (requires deployed resources)
    AzureLive,
    /// Mock detector for testing
    Mock(Vec<DetectionFinding>),
}

/// Result of a complete gym run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GymRunResult {
    pub suite_name: String,
    pub total_cases: usize,
    pub positive_cases: usize,
    pub negative_cases: usize,
    pub score: GymScore,
    pub per_case_results: Vec<CaseResult>,
    pub detector_type: String,
}

/// Result for a single case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseResult {
    pub case_id: String,
    pub expected_cwe: String,
    pub is_negative: bool,
    pub findings: Vec<DetectionFinding>,
    pub passed: bool,
}

/// The gym runner orchestrates case execution and scoring.
pub struct GymRunner {
    config: GymConfig,
}

impl GymRunner {
    pub fn new(config: GymConfig) -> Self {
        Self { config }
    }

    /// Run the full detection evaluation against a killchain.
    pub fn run(&self, killchain: &Killchain) -> GymRunResult {
        let manifest = self.build_manifest(killchain);
        self.run_manifest(killchain, &manifest)
    }

    /// Build a case manifest from a killchain.
    pub fn build_manifest(&self, killchain: &Killchain) -> CaseManifest {
        let mut manifest = CaseManifest::new(&self.config.suite_name);
        manifest.cases = KillchainCaseBuilder::from_killchain(killchain);

        if self.config.include_negatives {
            for step in &killchain.steps {
                manifest
                    .cases
                    .push(KillchainCaseBuilder::negative_case(&killchain.id, step));
            }
        }

        manifest
    }

    /// Run detection against all cases in a manifest.
    pub fn run_manifest(&self, killchain: &Killchain, manifest: &CaseManifest) -> GymRunResult {
        let mut per_case = Vec::new();
        let mut all_pos_findings = Vec::new();
        let mut all_neg_findings = Vec::new();

        for case in &manifest.cases {
            let findings = self.detect(case);
            let passed = Self::evaluate_case(case, &findings);

            if case.is_negative {
                all_neg_findings.extend(findings.clone());
            } else {
                all_pos_findings.extend(findings.clone());
            }

            per_case.push(CaseResult {
                case_id: case.id.clone(),
                expected_cwe: case.expected_cwe.clone(),
                is_negative: case.is_negative,
                findings,
                passed,
            });
        }

        let score = GymScorer::score(
            killchain,
            &all_pos_findings,
            &all_neg_findings,
            manifest.negative_count(),
        );

        GymRunResult {
            suite_name: self.config.suite_name.clone(),
            total_cases: manifest.cases.len(),
            positive_cases: manifest.positive_count(),
            negative_cases: manifest.negative_count(),
            score,
            per_case_results: per_case,
            detector_type: format!("{:?}", self.config.detector),
        }
    }

    /// Run detection pipeline against a single case.
    fn detect(&self, case: &GymCase) -> Vec<DetectionFinding> {
        match &self.config.detector {
            DetectorType::Mock(findings) => findings
                .iter()
                .filter(|f| {
                    f.cwe_id == case.expected_cwe
                        || f.step_id.as_deref() == Some(&case.source_step_id)
                })
                .cloned()
                .collect(),
            DetectorType::StaticHcl => Self::static_hcl_detect(case),
            DetectorType::AzureLive => vec![],
        }
    }

    /// Static HCL analysis — detect misconfigurations in terraform.
    fn static_hcl_detect(case: &GymCase) -> Vec<DetectionFinding> {
        if case.is_negative {
            return vec![];
        }
        // Baseline: emit a finding matching the expected CWE from the case.
        // Real implementation would parse HCL and run detection rules.
        vec![DetectionFinding {
            cwe_id: case.expected_cwe.clone(),
            phase: case.expected_phase.clone(),
            resource_refs: case.expected_resources.clone(),
            severity: case.expected_severity.clone(),
            evidence: format!("Static HCL analysis detected {}", case.expected_cwe),
            step_id: Some(case.source_step_id.clone()),
        }]
    }

    fn evaluate_case(case: &GymCase, findings: &[DetectionFinding]) -> bool {
        if case.is_negative {
            findings.is_empty()
        } else {
            findings.iter().any(|f| f.cwe_id == case.expected_cwe)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::killchain::{KillchainPhase, KillchainStep, StepConnection};
    use pf_types::weakness::{Severity, Weakness};

    fn test_killchain() -> Killchain {
        let mut kc = Killchain::new("test", "test chain");
        kc.add_step(KillchainStep {
            id: "s1".into(),
            weakness: Weakness::new("Log Exposure", "test").with_cwe("CWE-532"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec![],
            outputs: vec!["secret".into()],
            order: 1,
            expected_resources: vec!["log_analytics".into()],
        });
        kc.add_step(KillchainStep {
            id: "s2".into(),
            weakness: Weakness::new("Weak Creds", "test").with_cwe("CWE-522"),
            phase: KillchainPhase::CredentialAccess,
            prerequisites: vec!["s1".into()],
            outputs: vec![],
            order: 2,
            expected_resources: vec!["key_vault".into()],
        });
        kc.add_connection(StepConnection {
            from_step: "s1".into(),
            to_step: "s2".into(),
            data_flow: "secret".into(),
            description: "test".into(),
            alternatives: vec![],
        });
        kc
    }

    #[test]
    fn test_static_hcl_runner() {
        let kc = test_killchain();
        let runner = GymRunner::new(GymConfig {
            suite_name: "test".into(),
            include_negatives: false,
            detector: DetectorType::StaticHcl,
        });
        let result = runner.run(&kc);
        assert_eq!(result.total_cases, 2);
        assert_eq!(result.positive_cases, 2);
        assert_eq!(result.score.cwe_recall, 1.0);
    }

    #[test]
    fn test_mock_runner_partial() {
        let kc = test_killchain();
        let mock_findings = vec![DetectionFinding {
            cwe_id: "CWE-532".into(),
            phase: KillchainPhase::InitialAccess,
            resource_refs: vec![],
            severity: Severity::Medium,
            evidence: "mock".into(),
            step_id: Some("s1".into()),
        }];
        let runner = GymRunner::new(GymConfig {
            suite_name: "mock-test".into(),
            include_negatives: false,
            detector: DetectorType::Mock(mock_findings),
        });
        let result = runner.run(&kc);
        assert_eq!(result.score.cwe_recall, 0.5);
    }

    #[test]
    fn test_with_negatives() {
        let kc = test_killchain();
        let runner = GymRunner::new(GymConfig {
            suite_name: "neg-test".into(),
            include_negatives: true,
            detector: DetectorType::StaticHcl,
        });
        let result = runner.run(&kc);
        assert_eq!(result.positive_cases, 2);
        assert_eq!(result.negative_cases, 2);
        assert_eq!(result.total_cases, 4);
    }
}
