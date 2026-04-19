//! Composite risk score computation from investigation findings.
//!
//! Produces a 0-100 score weighted by severity, with breakdown metrics
//! suitable for CISO dashboards and trend tracking.

use chrono::{DateTime, Utc};
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors from risk score computation.
#[derive(Error, Debug)]
pub enum RiskScoreError {
    #[error("invalid total_resources: must be > 0 when findings exist")]
    InvalidResourceCount,
}

/// Risk level classification derived from the numeric score.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Minimal,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Classify a numeric score (0-100) into a risk level.
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=19 => Self::Minimal,
            20..=39 => Self::Low,
            40..=59 => Self::Medium,
            60..=79 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Breakdown of finding counts by severity.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SeverityBreakdown {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl SeverityBreakdown {
    /// Total number of findings across all severities.
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }
}

/// A computed risk score with metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScore {
    /// Composite score 0-100.
    pub score: u32,
    /// Derived risk level.
    pub level: RiskLevel,
    /// Finding counts by severity.
    pub breakdown: SeverityBreakdown,
    /// Total resources evaluated.
    pub total_resources: usize,
    /// Ratio of critical findings to total findings (0.0-1.0).
    pub critical_ratio: f64,
    /// Ratio of high findings to total findings (0.0-1.0).
    pub high_ratio: f64,
    /// Percentage of resources with at least one finding (0.0-1.0).
    pub resource_exposure_pct: f64,
    /// When the score was computed.
    pub timestamp: DateTime<Utc>,
    /// Investigation run that produced this score.
    pub investigation_id: String,
    /// Tenant this score belongs to.
    pub tenant_id: String,
}

/// Severity weight constants.
const WEIGHT_CRITICAL: f64 = 10.0;
const WEIGHT_HIGH: f64 = 5.0;
const WEIGHT_MEDIUM: f64 = 2.0;
const WEIGHT_LOW: f64 = 1.0;

/// Compute a composite risk score from investigation findings.
///
/// Formula: `min(100, Σ(weight × count) / max(total_resources, 1) × 100)`
///
/// Returns a score of 0 when there are no findings.
pub fn compute_risk_score(
    findings: &[Finding],
    total_resources: usize,
    investigation_id: &str,
    tenant_id: &str,
) -> Result<RiskScore, RiskScoreError> {
    if !findings.is_empty() && total_resources == 0 {
        return Err(RiskScoreError::InvalidResourceCount);
    }

    let breakdown = count_by_severity(findings);
    let total_findings = breakdown.total();

    let weighted_sum = (breakdown.critical as f64) * WEIGHT_CRITICAL
        + (breakdown.high as f64) * WEIGHT_HIGH
        + (breakdown.medium as f64) * WEIGHT_MEDIUM
        + (breakdown.low as f64) * WEIGHT_LOW;

    let denominator = total_resources.max(1) as f64;
    let raw_score = (weighted_sum / denominator) * 100.0;
    let score = (raw_score.round() as u32).min(100);

    let critical_ratio = if total_findings > 0 {
        breakdown.critical as f64 / total_findings as f64
    } else {
        0.0
    };
    let high_ratio = if total_findings > 0 {
        breakdown.high as f64 / total_findings as f64
    } else {
        0.0
    };

    // Count unique resources that have findings.
    let affected_resources: std::collections::HashSet<&str> =
        findings.iter().map(|f| f.resource_id.as_str()).collect();
    let resource_exposure_pct = if total_resources > 0 {
        affected_resources.len() as f64 / total_resources as f64
    } else {
        0.0
    };

    let level = RiskLevel::from_score(score);

    Ok(RiskScore {
        score,
        level,
        breakdown,
        total_resources,
        critical_ratio,
        high_ratio,
        resource_exposure_pct,
        timestamp: Utc::now(),
        investigation_id: investigation_id.to_string(),
        tenant_id: tenant_id.to_string(),
    })
}

fn count_by_severity(findings: &[Finding]) -> SeverityBreakdown {
    let mut b = SeverityBreakdown::default();
    for f in findings {
        match f.severity {
            Severity::Critical => b.critical += 1,
            Severity::High => b.high += 1,
            Severity::Medium => b.medium += 1,
            Severity::Low => b.low += 1,
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_finding(severity: Severity, resource_id: &str) -> Finding {
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            cwe_id: "CWE-79".into(),
            title: "Test finding".into(),
            description: "desc".into(),
            severity,
            resource_id: resource_id.into(),
            resource_type: "azurerm_storage_account".into(),
            evidence: "evidence".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "test-agent".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn empty_findings_score_zero() {
        let score = compute_risk_score(&[], 10, "inv-1", "t-1").unwrap();
        assert_eq!(score.score, 0);
        assert_eq!(score.level, RiskLevel::Minimal);
        assert_eq!(score.breakdown.total(), 0);
    }

    #[test]
    fn all_critical_findings_high_score() {
        let findings: Vec<Finding> = (0..5)
            .map(|i| make_finding(Severity::Critical, &format!("res-{i}")))
            .collect();
        let score = compute_risk_score(&findings, 5, "inv-2", "t-1").unwrap();
        // 5 critical * 10 / 5 * 100 = 1000 → clamped to 100
        assert_eq!(score.score, 100);
        assert_eq!(score.level, RiskLevel::Critical);
    }

    #[test]
    fn all_low_findings_low_score() {
        let findings: Vec<Finding> = (0..3)
            .map(|i| make_finding(Severity::Low, &format!("res-{i}")))
            .collect();
        let score = compute_risk_score(&findings, 100, "inv-3", "t-1").unwrap();
        // 3 * 1 / 100 * 100 = 3
        assert_eq!(score.score, 3);
        assert_eq!(score.level, RiskLevel::Minimal);
    }

    #[test]
    fn mixed_severity_scoring() {
        let findings = vec![
            make_finding(Severity::Critical, "r1"),
            make_finding(Severity::High, "r2"),
            make_finding(Severity::Medium, "r3"),
            make_finding(Severity::Low, "r4"),
        ];
        let score = compute_risk_score(&findings, 20, "inv-4", "t-1").unwrap();
        // (10 + 5 + 2 + 1) / 20 * 100 = 90
        assert_eq!(score.score, 90);
        assert_eq!(score.level, RiskLevel::Critical);
        assert_eq!(score.breakdown.critical, 1);
        assert_eq!(score.breakdown.high, 1);
    }

    #[test]
    fn score_clamped_to_100() {
        let findings: Vec<Finding> = (0..50)
            .map(|i| make_finding(Severity::Critical, &format!("res-{i}")))
            .collect();
        let score = compute_risk_score(&findings, 1, "inv-5", "t-1").unwrap();
        assert_eq!(score.score, 100);
    }

    #[test]
    fn error_on_zero_resources_with_findings() {
        let findings = vec![make_finding(Severity::High, "r1")];
        let result = compute_risk_score(&findings, 0, "inv-6", "t-1");
        assert!(result.is_err());
    }

    #[test]
    fn zero_resources_zero_findings_ok() {
        let score = compute_risk_score(&[], 0, "inv-7", "t-1").unwrap();
        assert_eq!(score.score, 0);
    }

    #[test]
    fn critical_ratio_computation() {
        let findings = vec![
            make_finding(Severity::Critical, "r1"),
            make_finding(Severity::Low, "r2"),
            make_finding(Severity::Low, "r3"),
            make_finding(Severity::Low, "r4"),
        ];
        let score = compute_risk_score(&findings, 10, "inv-8", "t-1").unwrap();
        assert!((score.critical_ratio - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    fn resource_exposure_pct() {
        let findings = vec![
            make_finding(Severity::High, "r1"),
            make_finding(Severity::High, "r1"), // duplicate resource
            make_finding(Severity::Medium, "r2"),
        ];
        let score = compute_risk_score(&findings, 10, "inv-9", "t-1").unwrap();
        assert!((score.resource_exposure_pct - 0.2).abs() < f64::EPSILON);
    }

    #[test]
    fn risk_level_boundaries() {
        assert_eq!(RiskLevel::from_score(0), RiskLevel::Minimal);
        assert_eq!(RiskLevel::from_score(19), RiskLevel::Minimal);
        assert_eq!(RiskLevel::from_score(20), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(39), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(40), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(59), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(60), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(79), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(80), RiskLevel::Critical);
        assert_eq!(RiskLevel::from_score(100), RiskLevel::Critical);
    }

    #[test]
    fn serialization_round_trip() {
        let score = compute_risk_score(&[], 5, "inv-10", "t-1").unwrap();
        let json = serde_json::to_string(&score).unwrap();
        let parsed: RiskScore = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.score, score.score);
        assert_eq!(parsed.tenant_id, "t-1");
    }
}
