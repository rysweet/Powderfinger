//! Investigation report generation — JSON, summary, remediation.

use crate::InvestigationSummary;
use pf_agent::context::Finding;
use pf_workflow::WorkflowResult;
use serde::{Deserialize, Serialize};

/// Full investigation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationReport {
    pub summary: InvestigationSummary,
    pub findings: Vec<Finding>,
    pub remediation_plan: Vec<RemediationItem>,
    pub generated_at: String,
}

/// A single remediation recommendation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationItem {
    pub finding_id: String,
    pub cwe_id: String,
    pub priority: u32,
    pub description: String,
    pub terraform_patch: Option<String>,
}

/// Generate a report from workflow results.
pub fn generate_report(
    summary: &InvestigationSummary,
    result: &WorkflowResult,
) -> InvestigationReport {
    let remediation_plan: Vec<RemediationItem> = result
        .merged_findings
        .iter()
        .enumerate()
        .map(|(i, f)| RemediationItem {
            finding_id: f.id.clone(),
            cwe_id: f.cwe_id.clone(),
            priority: (i + 1) as u32,
            description: f
                .remediation
                .clone()
                .unwrap_or_else(|| format!("Remediate {} on {}", f.cwe_id, f.resource_id)),
            terraform_patch: None,
        })
        .collect();

    InvestigationReport {
        summary: summary.clone(),
        findings: result.merged_findings.clone(),
        remediation_plan,
        generated_at: chrono::Utc::now().to_rfc3339(),
    }
}

/// Serialize report to JSON.
pub fn report_to_json(report: &InvestigationReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_workflow::WorkflowPattern;

    #[test]
    fn test_generate_empty_report() {
        let summary = InvestigationSummary {
            tenant_id: "t1".into(),
            pattern: WorkflowPattern::Pipeline,
            resources_scanned: 0,
            findings_count: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            total_cost_usd: 0.0,
            duration_ms: 100,
        };
        let result = WorkflowResult {
            workflow_id: "wf1".into(),
            pattern: WorkflowPattern::Pipeline,
            agent_results: vec![],
            merged_findings: vec![],
            total_cost_usd: 0.0,
            total_tokens: 0,
            duration_ms: 100,
            status: pf_workflow::WorkflowStatus::Complete,
        };
        let report = generate_report(&summary, &result);
        assert!(report.findings.is_empty());
        assert!(report.remediation_plan.is_empty());
        let json = report_to_json(&report);
        assert!(json.contains("t1"));
    }
}
