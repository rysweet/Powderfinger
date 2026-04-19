//! Formatting helpers for investigation reports (text, markdown).

use pf_investigate::report::InvestigationReport;
use pf_types::weakness::Severity;

pub(crate) fn count_sev(report: &InvestigationReport, sev: Severity) -> usize {
    report.findings.iter().filter(|f| f.severity == sev).count()
}

pub(crate) fn render_text(report: &InvestigationReport) -> String {
    let mut out = String::new();
    out.push_str("=== Powderfinger Findings ===\n");
    out.push_str(&format!("Tenant:    {}\n", report.summary.tenant_id));
    out.push_str(&format!("Findings:  {}\n\n", report.findings.len()));
    for (i, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "{:>3}. [{:?}] {} {}\n     resource: {}\n     {}\n",
            i + 1,
            f.severity,
            f.cwe_id,
            f.title,
            f.resource_id,
            f.description,
        ));
        if let Some(rem) = &f.remediation {
            out.push_str(&format!("     remediation: {rem}\n"));
        }
    }
    out
}

pub(crate) fn render_markdown(report: &InvestigationReport) -> String {
    let mut md = String::from("# Investigation Report\n\n");
    md.push_str(&format!(
        "**Tenant:** {}  \n**Resources scanned:** {}  \n**Findings:** {} (Critical: {}, High: {}, Medium: {}, Low: {})\n\n",
        report.summary.tenant_id,
        report.summary.resources_scanned,
        report.findings.len(),
        report.by_severity.critical.len(),
        report.by_severity.high.len(),
        report.by_severity.medium.len(),
        report.by_severity.low.len(),
    ));

    // CWE summary
    if !report.by_cwe.is_empty() {
        md.push_str("## Findings by CWE\n\n");
        md.push_str("| CWE | Title | Count | Severity |\n");
        md.push_str("|-----|-------|-------|----------|\n");
        for g in &report.by_cwe {
            md.push_str(&format!(
                "| {} | {} | {} | {:?} |\n",
                g.cwe_id, g.title, g.count, g.severity
            ));
        }
        md.push('\n');
    }

    // Resource group summary
    if !report.by_resource_group.is_empty() {
        const RG_REPORT_LIMIT: usize = 20;
        md.push_str("## Hotspot Resource Groups\n\n");
        md.push_str("| Resource Group | Findings | Critical | Resources |\n");
        md.push_str("|----------------|----------|----------|----------|\n");
        for rg in report.by_resource_group.iter().take(RG_REPORT_LIMIT) {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                rg.resource_group, rg.finding_count, rg.critical_count, rg.resource_count
            ));
        }
        if report.by_resource_group.len() > RG_REPORT_LIMIT {
            md.push_str(&format!(
                "\n_… {} additional resource groups omitted_\n",
                report.by_resource_group.len() - RG_REPORT_LIMIT
            ));
        }
        md.push('\n');
    }

    // Full findings table
    md.push_str("## All Findings\n\n");
    md.push_str("| # | Severity | CWE | Title | Resource |\n");
    md.push_str("|---|----------|-----|-------|----------|\n");
    for (i, f) in report.findings.iter().enumerate() {
        md.push_str(&format!(
            "| {} | {:?} | {} | {} | {} |\n",
            i + 1,
            f.severity,
            f.cwe_id,
            f.title,
            f.resource_id
        ));
    }

    if !report.remediation_plan.is_empty() {
        md.push_str("\n## Remediations\n\n");
        for r in &report.remediation_plan {
            md.push_str(&format!(
                "- **{}** (P{}): {}\n",
                r.cwe_id, r.priority, r.description
            ));
        }
    }
    md
}
