//! CLI handlers for the `investigate` subcommand.

use anyhow::Result;
use pf_investigate::InvestigationConfig;
use pf_investigate::report::{
    InvestigationReport, generate_report, report_to_json, report_to_sarif,
};
use pf_investigate::report_formats::{to_html, to_sarif_string};
use pf_types::weakness::Severity;
use pf_workflow::WorkflowPattern;

/// Run investigation with the given pattern.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    tenant_id: &str,
    pattern: &str,
    subscription: Option<&str>,
    output_dir: &str,
    azure_config_dir: Option<&str>,
    stream: bool,
    format: Option<&str>,
    output: Option<&str>,
    resource_groups: &[String],
) -> Result<()> {
    let wp = parse_pattern(pattern)?;
    let mut config = InvestigationConfig::new(tenant_id).with_pattern(wp);
    if let Some(sub) = subscription {
        config.subscription_filter = Some(vec![sub.to_string()]);
    }
    if !resource_groups.is_empty() {
        config.resource_group_filter = Some(resource_groups.to_vec());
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
    if !resource_groups.is_empty() {
        println!("║ RG filter:    {}", resource_groups.join(", "));
    }
    if let Some(dir) = azure_config_dir {
        println!("║ Azure Config: {dir}");
    }
    println!("║ Output:       {output_dir}");
    if stream {
        println!("║ Streaming:    enabled");
    }
    println!("╚════════════════════════════════╝\n");

    // Set up streaming subscriber only when requested
    if stream {
        use pf_workflow::bus::MessageKind;
        let bus = pf_workflow::bus::MessageBus::new();
        bus.subscribe(std::sync::Arc::new(
            |msg: &pf_workflow::bus::AgentMessage| match &msg.kind {
                MessageKind::FindingDiscovered(f) => {
                    eprintln!(
                        "  🔍 [{:?}] {} — {} ({})",
                        f.severity, f.cwe_id, f.title, msg.sender
                    );
                }
                MessageKind::AgentComplete {
                    findings_count,
                    duration_ms,
                } => {
                    eprintln!(
                        "  ✓ {} complete: {} findings in {}ms",
                        msg.sender, findings_count, duration_ms
                    );
                }
                MessageKind::PhaseStarted { phase, agent_count } => {
                    eprintln!("\n▶ Phase: {} ({} agents)", phase, agent_count);
                }
                MessageKind::Progress { message } => {
                    eprintln!("  ℹ {message}");
                }
            },
        ));
        config.message_bus = Some(bus);
    }

    let (wf_result, summary) = pf_investigate::orchestrator::run_investigation(&config)
        .await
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

    if let Some(fmt) = format {
        return emit_single_format(&report, fmt, output);
    }

    std::fs::create_dir_all(output_dir)?;
    let report_path = format!("{output_dir}/investigation-report.json");
    std::fs::write(&report_path, report_to_json(&report))?;
    println!("\n  Report written to: {report_path}");

    let summary_path = format!("{output_dir}/findings-summary.md");
    std::fs::write(&summary_path, render_markdown(&report))?;
    println!("  Summary written to: {summary_path}");

    let sarif_path = format!("{output_dir}/findings.sarif");
    std::fs::write(&sarif_path, report_to_sarif(&report))?;
    println!("  SARIF written to: {sarif_path}");

    Ok(())
}

/// Emit a single formatted output (text|json|sarif|html).
///
/// `output` may be a file path, "-" for stdout, or `None` (defaults to stdout).
fn emit_single_format(
    report: &InvestigationReport,
    format: &str,
    output: Option<&str>,
) -> Result<()> {
    let body = match format.to_lowercase().as_str() {
        "text" | "txt" => render_text(report),
        "json" => report_to_json(report),
        "sarif" => to_sarif_string(&report.findings),
        "html" => to_html(&report.findings),
        other => anyhow::bail!("Unknown format '{other}'. Use: text, json, sarif, html"),
    };

    match output {
        None | Some("-") => {
            println!("\n{body}");
        }
        Some(path) => {
            if let Some(parent) = std::path::Path::new(path).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, &body)?;
            println!("\n  {} written to: {path}", format.to_uppercase());
        }
    }
    Ok(())
}

fn render_text(report: &InvestigationReport) -> String {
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

/// List saved investigation snapshots.
pub fn history() -> Result<()> {
    let store_path = std::path::Path::new("outputs/investigations");
    let store = pf_investigate::persistence::InvestigationStore::new(store_path).map_err(|e| {
        anyhow::anyhow!(
            "Cannot open investigation store at {}: {e}",
            store_path.display()
        )
    })?;
    let ids = store.list()?;
    if ids.is_empty() {
        println!("No saved investigations. Run `investigate run` first.");
        return Ok(());
    }
    println!("Saved investigations ({}):\n", ids.len());
    println!(
        "{:<40} {:<12} {:>8} {:>6} {:>6}",
        "ID", "Tenant", "Findings", "Crit", "High"
    );
    println!("{}", "-".repeat(76));
    for id in &ids {
        match store.load(id) {
            Ok(snap) => {
                let tenant_display: String =
                    snap.config_summary.tenant_id.chars().take(12).collect();
                println!(
                    "{:<40} {:<12} {:>8} {:>6} {:>6}",
                    snap.id,
                    tenant_display,
                    snap.summary.findings_count,
                    snap.summary.critical_count,
                    snap.summary.high_count,
                );
            }
            Err(e) => {
                eprintln!("  Warning: failed to load snapshot '{id}': {e}");
            }
        }
    }
    Ok(())
}

/// Compare two investigation snapshots.
pub fn compare(baseline_id: &str, current_id: &str) -> Result<()> {
    let store = pf_investigate::persistence::InvestigationStore::new(std::path::Path::new(
        "outputs/investigations",
    ))?;

    let resolve = |id: &str| -> Result<pf_investigate::persistence::InvestigationSnapshot> {
        if id == "latest" {
            store
                .latest()?
                .ok_or_else(|| anyhow::anyhow!("No saved investigations"))
        } else {
            store
                .load(id)
                .map_err(|e| anyhow::anyhow!("Failed to load snapshot '{id}': {e}"))
        }
    };

    let baseline = resolve(baseline_id)?;
    let current = resolve(current_id)?;
    let diff = pf_investigate::persistence::diff_snapshots(&baseline, &current);

    println!("╔══ Investigation Comparison ══╗");
    println!("║ Baseline: {}", diff.baseline_id);
    println!("║ Current:  {}", diff.current_id);
    println!("╠════════════════════════════════╣");
    println!("║ Findings Δ:  {:+}", diff.summary_delta.findings_delta);
    println!("║ Critical Δ:  {:+}", diff.summary_delta.critical_delta);
    println!("║ High Δ:      {:+}", diff.summary_delta.high_delta);
    println!("║ Resources Δ: {:+}", diff.summary_delta.resources_delta);
    println!("╚════════════════════════════════╝\n");

    if !diff.new_findings.is_empty() {
        println!("🔴 New findings ({}):", diff.new_findings.len());
        for f in &diff.new_findings {
            println!("  [{:?}] {} — {}", f.severity, f.cwe_id, f.title);
        }
        println!();
    }
    if !diff.resolved_findings.is_empty() {
        println!("🟢 Resolved findings ({}):", diff.resolved_findings.len());
        for f in &diff.resolved_findings {
            println!("  [{:?}] {} — {}", f.severity, f.cwe_id, f.title);
        }
        println!();
    }
    if !diff.severity_changes.is_empty() {
        println!("🟡 Severity changes ({}):", diff.severity_changes.len());
        for c in &diff.severity_changes {
            println!(
                "  {} on {}: {:?} → {:?}",
                c.cwe_id, c.resource_id, c.old_severity, c.new_severity
            );
        }
    }
    if diff.new_findings.is_empty()
        && diff.resolved_findings.is_empty()
        && diff.severity_changes.is_empty()
    {
        println!("No changes between investigations.");
    }
    Ok(())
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
        md.push_str("## Hotspot Resource Groups\n\n");
        md.push_str("| Resource Group | Findings | Critical | Resources |\n");
        md.push_str("|----------------|----------|----------|----------|\n");
        for rg in report.by_resource_group.iter().take(20) {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                rg.resource_group, rg.finding_count, rg.critical_count, rg.resource_count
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
