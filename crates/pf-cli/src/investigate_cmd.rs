//! CLI handlers for the `investigate` subcommand.

use anyhow::Result;
use pf_investigate::InvestigationConfig;
use pf_investigate::report::{InvestigationReport, generate_report, report_to_json};
use pf_types::weakness::Severity;
use pf_workflow::WorkflowPattern;

/// Run investigation with the given pattern.
pub fn run(
    tenant_id: &str,
    pattern: &str,
    subscription: Option<&str>,
    output_dir: &str,
    azure_config_dir: Option<&str>,
) -> Result<()> {
    let wp = parse_pattern(pattern)?;
    let mut config = InvestigationConfig::new(tenant_id).with_pattern(wp);
    if let Some(sub) = subscription {
        config.subscription_filter = Some(vec![sub.to_string()]);
    }
    if let Some(dir) = azure_config_dir {
        config.azure_config_dir = Some(dir.to_string());
    }

    println!("╔══ Powderfinger Investigation ══╗");
    println!("║ Tenant:       {tenant_id}");
    println!("║ Pattern:      {pattern}");
    if let Some(sub) = subscription {
        println!("║ Subscription: {sub}");
    }
    if let Some(dir) = azure_config_dir {
        println!("║ Azure Config: {dir}");
    }
    println!("║ Output:       {output_dir}");
    println!("╚════════════════════════════════╝\n");

    let rt = tokio::runtime::Runtime::new()?;
    let (wf_result, summary) = rt
        .block_on(pf_investigate::orchestrator::run_investigation(&config))
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let report = generate_report(&summary, &wf_result);

    println!("=== Investigation Report ===");
    println!("  Findings:      {}", report.findings.len());
    println!(
        "  Critical:      {}",
        count_sev(&report, Severity::Critical)
    );
    println!("  High:          {}", count_sev(&report, Severity::High));
    println!("  Medium:        {}", count_sev(&report, Severity::Medium));
    println!("  Low:           {}", count_sev(&report, Severity::Low));
    println!("  Remediations:  {}", report.remediation_plan.len());

    std::fs::create_dir_all(output_dir)?;
    let report_path = format!("{output_dir}/investigation-report.json");
    std::fs::write(&report_path, report_to_json(&report))?;
    println!("\n  Report written to: {report_path}");

    let summary_path = format!("{output_dir}/findings-summary.md");
    std::fs::write(&summary_path, render_markdown(&report))?;
    println!("  Summary written to: {summary_path}");

    Ok(())
}

/// List available investigation patterns.
pub fn list_patterns() {
    println!("Available investigation patterns:");
    println!("  pipeline      — Sequential: scan → extract → correlate → paths → remediate");
    println!("  debate        — Adversarial: exploit-analyst vs defense-analyst + verdict");
    println!("  swarm         — Parallel: all specialists run simultaneously, merge findings");
    println!("  hierarchical  — Lead agent delegates to specialists, synthesizes results");
    println!("  mapreduce     — Per-resource-group parallel analysis, cross-RG merge");
    println!("  consensus     — Vote-based: multiple agents validate each finding");
    println!("  iterative     — Repeated passes until convergence");
}

fn parse_pattern(s: &str) -> Result<WorkflowPattern> {
    match s.to_lowercase().as_str() {
        "pipeline" => Ok(WorkflowPattern::Pipeline),
        "debate" => Ok(WorkflowPattern::Debate),
        "swarm" => Ok(WorkflowPattern::Swarm),
        "hierarchical" => Ok(WorkflowPattern::Hierarchical),
        "mapreduce" | "map-reduce" => Ok(WorkflowPattern::MapReduce),
        "consensus" => Ok(WorkflowPattern::Consensus),
        "iterative" => Ok(WorkflowPattern::Iterative),
        _ => anyhow::bail!(
            "Unknown pattern: {s}. Use: pipeline, debate, swarm, hierarchical, mapreduce, consensus, iterative"
        ),
    }
}

fn count_sev(report: &InvestigationReport, sev: Severity) -> usize {
    report.findings.iter().filter(|f| f.severity == sev).count()
}

fn render_markdown(report: &InvestigationReport) -> String {
    let mut md = String::from("# Investigation Report\n\n");
    md.push_str(&format!("**Findings:** {}\n\n", report.findings.len()));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pattern() {
        assert!(matches!(
            parse_pattern("pipeline"),
            Ok(WorkflowPattern::Pipeline)
        ));
        assert!(matches!(
            parse_pattern("debate"),
            Ok(WorkflowPattern::Debate)
        ));
        assert!(matches!(parse_pattern("swarm"), Ok(WorkflowPattern::Swarm)));
        assert!(parse_pattern("bogus").is_err());
    }

    #[test]
    fn test_list_patterns() {
        list_patterns();
    }
}
