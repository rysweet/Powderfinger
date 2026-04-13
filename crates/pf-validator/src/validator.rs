use pf_types::killchain::Killchain;
use pf_types::validation::{ValidationReport, ValidationResult, ValidationStatus};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::executor::{ExecutionContext, execute_probes};
use crate::probes::{Probe, ProbeResult, probes_for_cwe};

#[derive(Error, Serialize, Deserialize, Debug, Clone)]
pub enum ValidationError {
    #[error("No CWEs to validate")]
    NoCwes,
    /// Reserved for future live probe execution failures
    #[allow(dead_code)]
    #[error("Probe execution failed: {0}")]
    ProbeFailed(String),
}

/// Validates deployed killchains against their CWE criteria
#[derive(Debug, Clone)]
pub struct Validator;

impl Validator {
    pub fn new() -> Self {
        Self
    }

    /// Generate all probes needed to validate a killchain
    #[tracing::instrument(skip_all, fields(chain_id = %killchain.id))]
    pub fn plan_probes(&self, killchain: &Killchain) -> Vec<Probe> {
        tracing::info!("Planning validation probes");
        killchain
            .cwe_ids()
            .iter()
            .flat_map(|cwe_id| probes_for_cwe(cwe_id))
            .collect()
    }

    /// Validate a killchain given probe results
    #[tracing::instrument(skip_all, fields(chain_id = %killchain.id, probe_count = results.len()))]
    pub fn evaluate(
        &self,
        killchain: &Killchain,
        results: &[ProbeResult],
    ) -> Result<ValidationReport, ValidationError> {
        tracing::info!("Evaluating validation results");
        let cwe_ids = killchain.cwe_ids();
        if cwe_ids.is_empty() {
            return Err(ValidationError::NoCwes);
        }

        let validation_results: Vec<ValidationResult> = results
            .iter()
            .map(|r| ValidationResult {
                criterion: r.cwe_id.clone(),
                status: if r.passed {
                    ValidationStatus::Pass
                } else {
                    ValidationStatus::Fail
                },
                evidence: r.evidence.clone(),
                error_message: if r.passed {
                    None
                } else {
                    Some(r.actual_behavior.clone())
                },
                timestamp: chrono::Utc::now(),
            })
            .collect();

        Ok(ValidationReport::new(&killchain.id, validation_results))
    }

    /// Convenience: run a dry-run validation (all probes planned, none executed)
    pub fn dry_run(&self, killchain: &Killchain) -> Result<ValidationReport, ValidationError> {
        let probes = self.plan_probes(killchain);
        let simulated_results: Vec<ProbeResult> = probes
            .iter()
            .map(|p| ProbeResult::fail(p, "Not executed (dry run)"))
            .collect();
        self.evaluate(killchain, &simulated_results)
    }

    /// Execute probes against live infrastructure and return a validation report.
    #[tracing::instrument(skip_all, fields(chain_id = %killchain.id))]
    pub fn validate_live(
        &self,
        killchain: &Killchain,
        chain_dir: &str,
    ) -> Result<ValidationReport, ValidationError> {
        tracing::info!("Validating live infrastructure");
        let probes = self.plan_probes(killchain);
        if probes.is_empty() {
            return Err(ValidationError::NoCwes);
        }
        let mut ctx = ExecutionContext::new(chain_dir);
        let results = execute_probes(&probes, &mut ctx);
        self.evaluate(killchain, &results)
    }

    /// Execute probes with an existing context (allows pre-set resource group).
    pub fn validate_with_context(
        &self,
        killchain: &Killchain,
        ctx: &mut ExecutionContext,
    ) -> Result<ValidationReport, ValidationError> {
        let probes = self.plan_probes(killchain);
        if probes.is_empty() {
            return Err(ValidationError::NoCwes);
        }
        let results = execute_probes(&probes, ctx);
        self.evaluate(killchain, &results)
    }
}

impl Default for Validator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::killchain::{KillchainPhase, KillchainStep};
    use pf_types::weakness::Weakness;

    fn test_killchain() -> Killchain {
        let mut kc = Killchain::new("Test", "test killchain");
        kc.add_step(KillchainStep {
            id: "s1".into(),
            weakness: Weakness::new("Log Exposure", "test").with_cwe("CWE-532"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec![],
            outputs: vec![],
            order: 1,
            expected_resources: vec![],
        });
        kc.add_step(KillchainStep {
            id: "s2".into(),
            weakness: Weakness::new("Weak Creds", "test").with_cwe("CWE-522"),
            phase: KillchainPhase::CredentialAccess,
            prerequisites: vec!["s1".into()],
            outputs: vec![],
            order: 2,
            expected_resources: vec![],
        });
        kc
    }

    #[test]
    fn test_plan_probes() {
        let kc = test_killchain();
        let validator = Validator::new();
        let probes = validator.plan_probes(&kc);
        assert!(probes.len() >= 3);
    }

    #[test]
    fn test_all_pass() {
        let kc = test_killchain();
        let validator = Validator::new();
        let probes = validator.plan_probes(&kc);
        let results: Vec<ProbeResult> = probes
            .iter()
            .map(|p| ProbeResult::pass(p, "weakness confirmed"))
            .collect();
        let report = validator.evaluate(&kc, &results).unwrap();
        assert_eq!(report.overall_status, ValidationStatus::Pass);
    }

    #[test]
    fn test_with_failures() {
        let kc = test_killchain();
        let validator = Validator::new();
        let probes = validator.plan_probes(&kc);
        let mut results: Vec<ProbeResult> =
            probes.iter().map(|p| ProbeResult::pass(p, "ok")).collect();
        if let Some(last) = results.last_mut() {
            last.passed = false;
        }
        let report = validator.evaluate(&kc, &results).unwrap();
        assert_eq!(report.overall_status, ValidationStatus::Fail);
    }

    #[test]
    fn test_dry_run() {
        let kc = test_killchain();
        let validator = Validator::new();
        let report = validator.dry_run(&kc).unwrap();
        assert_eq!(report.overall_status, ValidationStatus::Fail);
        assert!(report.fail_count() > 0);
    }

    // --- P3-error-paths: Error handling tests ---

    #[test]
    fn test_empty_killchain_errors() {
        let kc = Killchain::new("Empty", "no steps");
        let validator = Validator::new();
        let result = validator.dry_run(&kc);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, ValidationError::NoCwes));
    }

    #[test]
    fn test_evaluate_no_results_defaults_to_fail() {
        let kc = test_killchain();
        let validator = Validator::new();
        let report = validator.evaluate(&kc, &[]).unwrap();
        assert_eq!(
            report.overall_status,
            ValidationStatus::Fail,
            "no validation results should default to Fail"
        );
    }

    #[test]
    fn test_validator_debug_clone() {
        let v = Validator::new();
        let v2 = v.clone();
        assert!(format!("{:?}", v).contains("Validator"));
        assert!(format!("{:?}", v2).contains("Validator"));
    }

    #[test]
    fn test_plan_probes_unknown_cwe() {
        let mut kc = Killchain::new("Unknown", "unknown CWE");
        kc.add_step(KillchainStep {
            id: "s1".into(),
            weakness: Weakness::new("Unknown", "test").with_cwe("CWE-99999"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec![],
            outputs: vec![],
            order: 1,
            expected_resources: vec![],
        });
        let validator = Validator::new();
        // Should not panic — just returns empty or generic probes
        let _probes = validator.plan_probes(&kc);
    }
}
