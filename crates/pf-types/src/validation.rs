use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Method used to validate a deployed weakness
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMethod {
    HttpProbe,
    AzureSdkQuery,
    CliCheck,
    LogSearch,
    CredentialAccess,
    PrivilegeTest,
    CodeInjection,
    Custom(String),
}

/// A criterion that must pass for a weakness to be considered validated
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationCriterion {
    pub name: String,
    pub description: String,
    pub method: ValidationMethod,
    pub expected_outcome: String,
    pub cwe_id: Option<String>,
}

/// Result of a single validation check
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ValidationStatus {
    Pass,
    Fail,
    Error,
    Skipped,
}

/// Result of running one validation criterion
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationResult {
    pub criterion: String,
    pub status: ValidationStatus,
    pub evidence: Option<String>,
    pub error_message: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Aggregate validation report for a weakness or killchain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationReport {
    pub target_id: String,
    pub results: Vec<ValidationResult>,
    pub overall_status: ValidationStatus,
    pub timestamp: DateTime<Utc>,
}

impl ValidationReport {
    pub fn new(target_id: impl Into<String>, results: Vec<ValidationResult>) -> Self {
        let overall = if results.is_empty() {
            // No validation results means we can't confirm pass
            ValidationStatus::Fail
        } else if results.iter().all(|r| r.status == ValidationStatus::Pass) {
            ValidationStatus::Pass
        } else if results.iter().any(|r| r.status == ValidationStatus::Error) {
            ValidationStatus::Error
        } else {
            ValidationStatus::Fail
        };
        Self {
            target_id: target_id.into(),
            results,
            overall_status: overall,
            timestamp: Utc::now(),
        }
    }

    pub fn pass_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.status == ValidationStatus::Pass)
            .count()
    }

    pub fn fail_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.status == ValidationStatus::Fail)
            .count()
    }

    pub fn pass_rate(&self) -> f64 {
        if self.results.is_empty() {
            return 0.0;
        }
        self.pass_count() as f64 / self.results.len() as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_result(name: &str, status: ValidationStatus) -> ValidationResult {
        ValidationResult {
            criterion: name.into(),
            status,
            evidence: None,
            error_message: None,
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn test_validation_report_all_pass() {
        let report = ValidationReport::new(
            "w1",
            vec![
                make_result("check1", ValidationStatus::Pass),
                make_result("check2", ValidationStatus::Pass),
            ],
        );
        assert_eq!(report.overall_status, ValidationStatus::Pass);
        assert_eq!(report.pass_rate(), 1.0);
    }

    #[test]
    fn test_validation_report_with_failure() {
        let report = ValidationReport::new(
            "w1",
            vec![
                make_result("check1", ValidationStatus::Pass),
                make_result("check2", ValidationStatus::Fail),
            ],
        );
        assert_eq!(report.overall_status, ValidationStatus::Fail);
        assert_eq!(report.pass_count(), 1);
        assert_eq!(report.fail_count(), 1);
        assert!((report.pass_rate() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn test_validation_serialization() {
        let report =
            ValidationReport::new("w1", vec![make_result("check1", ValidationStatus::Pass)]);
        let json = serde_json::to_string(&report).unwrap();
        let parsed: ValidationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.target_id, report.target_id);
    }

    #[test]
    fn test_empty_results_fail() {
        let report = ValidationReport::new("w1", vec![]);
        assert_eq!(report.overall_status, ValidationStatus::Fail);
    }
}
