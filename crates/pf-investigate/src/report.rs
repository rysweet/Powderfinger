//! Investigation report generation — JSON, Markdown, SARIF, remediation.

use crate::InvestigationSummary;
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use pf_workflow::WorkflowResult;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Full investigation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationReport {
    pub summary: InvestigationSummary,
    pub findings: Vec<Finding>,
    pub remediation_plan: Vec<RemediationItem>,
    pub by_severity: SeverityBreakdown,
    pub by_cwe: Vec<CweGroup>,
    pub by_resource_group: Vec<ResourceGroupSummary>,
    pub generated_at: String,
}

/// Severity-grouped finding counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeverityBreakdown {
    pub critical: Vec<String>,
    pub high: Vec<String>,
    pub medium: Vec<String>,
    pub low: Vec<String>,
}

/// Findings grouped by CWE ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CweGroup {
    pub cwe_id: String,
    pub title: String,
    pub count: usize,
    pub severity: Severity,
}

/// Findings grouped by resource group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceGroupSummary {
    pub resource_group: String,
    pub finding_count: usize,
    pub critical_count: usize,
    pub resource_count: usize,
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
    let findings = &result.merged_findings;
    let remediation_plan = build_remediation_plan(findings);
    let by_severity = build_severity_breakdown(findings);
    let by_cwe = build_cwe_groups(findings);
    let by_resource_group = build_rg_summaries(findings);

    InvestigationReport {
        summary: summary.clone(),
        findings: findings.clone(),
        remediation_plan,
        by_severity,
        by_cwe,
        by_resource_group,
        generated_at: chrono::Utc::now().to_rfc3339(),
    }
}

fn build_remediation_plan(findings: &[Finding]) -> Vec<RemediationItem> {
    findings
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
        .collect()
}

fn build_severity_breakdown(findings: &[Finding]) -> SeverityBreakdown {
    let mut b = SeverityBreakdown::default();
    for f in findings {
        let id = f.id.clone();
        match f.severity {
            Severity::Critical => b.critical.push(id),
            Severity::High => b.high.push(id),
            Severity::Medium => b.medium.push(id),
            Severity::Low => b.low.push(id),
        }
    }
    b
}

fn build_cwe_groups(findings: &[Finding]) -> Vec<CweGroup> {
    let mut map: HashMap<String, (String, usize, Severity)> = HashMap::new();
    for f in findings {
        let entry = map
            .entry(f.cwe_id.clone())
            .or_insert_with(|| (f.title.clone(), 0, f.severity.clone()));
        entry.1 += 1;
        // Keep highest severity per CWE group
        if severity_rank(&f.severity) > severity_rank(&entry.2) {
            entry.2 = f.severity.clone();
            entry.0 = f.title.clone();
        }
    }
    let mut groups: Vec<CweGroup> = map
        .into_iter()
        .map(|(cwe_id, (title, count, severity))| CweGroup {
            cwe_id,
            title,
            count,
            severity,
        })
        .collect();
    groups.sort_by_key(|g| std::cmp::Reverse(g.count));
    groups
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

fn build_rg_summaries(findings: &[Finding]) -> Vec<ResourceGroupSummary> {
    let mut map: HashMap<String, (usize, usize, std::collections::HashSet<String>)> =
        HashMap::new();
    for f in findings {
        let rg = extract_resource_group(&f.resource_id);
        let entry = map.entry(rg).or_default();
        entry.0 += 1;
        if f.severity == Severity::Critical {
            entry.1 += 1;
        }
        entry.2.insert(f.resource_id.clone());
    }
    let mut summaries: Vec<ResourceGroupSummary> = map
        .into_iter()
        .map(|(rg, (fc, cc, resources))| ResourceGroupSummary {
            resource_group: rg,
            finding_count: fc,
            critical_count: cc,
            resource_count: resources.len(),
        })
        .collect();
    summaries.sort_by_key(|s| std::cmp::Reverse(s.finding_count));
    summaries
}

fn extract_resource_group(resource_id: &str) -> String {
    let lower = resource_id.to_lowercase();
    if let Some(start) = lower.find("resourcegroups/") {
        let after = &resource_id[start + 15..];
        if let Some(end) = after.find('/') {
            return after[..end].to_string();
        }
        return after.to_string();
    }
    "unknown".into()
}

/// Serialize report to JSON.
pub fn report_to_json(report: &InvestigationReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

/// Generate SARIF 2.1.0 output for integration with security dashboards.
pub fn report_to_sarif(report: &InvestigationReport) -> String {
    let rules: Vec<serde_json::Value> = report
        .by_cwe
        .iter()
        .map(|g| {
            serde_json::json!({
                "id": g.cwe_id,
                "shortDescription": { "text": g.title },
                "helpUri": format!("https://cwe.mitre.org/data/definitions/{}.html",
                    g.cwe_id.strip_prefix("CWE-").unwrap_or(&g.cwe_id)),
                "properties": { "severity": format!("{:?}", g.severity) }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.cwe_id,
                "level": sarif_level(&f.severity),
                "message": { "text": format!("{}: {}", f.title, f.evidence) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.resource_id,
                            "uriBaseId": "AZURE"
                        }
                    }
                }],
                "properties": {
                    "severity": format!("{:?}", f.severity).to_lowercase(),
                    "resourceType": f.resource_type,
                    "confidence": f.confidence
                }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Powderfinger",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

fn sarif_level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
