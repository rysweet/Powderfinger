//! CLI handler for `powderfinger watch` — continuous validation loop.

use std::path::PathBuf;

use anyhow::Result;
use pf_watcher::DeltaReport;
use pf_watcher::continuous::{
    ContinuousConfig, ContinuousError, ContinuousValidator, InvestigationRunner, ValidationFinding,
    ValidationSnapshot, generate_run_id,
};

/// Adapter that calls `pf_investigate::orchestrator::run_investigation`.
struct CliRunner {
    agents_dir: String,
    demo: bool,
}

#[async_trait::async_trait]
impl InvestigationRunner for CliRunner {
    async fn run_investigation(
        &self,
        tenant_id: &str,
        subscription: Option<&str>,
        pattern: &str,
    ) -> Result<ValidationSnapshot, ContinuousError> {
        let wp = crate::investigate_cmd::parse_pattern(pattern)
            .map_err(|e| ContinuousError::Investigation(e.to_string()))?;
        let mut config = pf_investigate::InvestigationConfig::new(tenant_id).with_pattern(wp);
        config.demo_mode = self.demo;
        config.agents_dir = self.agents_dir.clone();
        if let Some(sub) = subscription {
            config.subscription_filter = Some(vec![sub.to_string()]);
        }
        let start = std::time::Instant::now();
        let (wf_result, summary) = pf_investigate::orchestrator::run_investigation(&config)
            .await
            .map_err(ContinuousError::Investigation)?;

        let findings = wf_result
            .merged_findings
            .iter()
            .map(|f| ValidationFinding {
                cwe_id: f.cwe_id.clone(),
                resource_id: f.resource_id.clone(),
                severity: format!("{:?}", f.severity),
                title: f.title.clone(),
            })
            .collect();

        Ok(ValidationSnapshot {
            run_id: generate_run_id(tenant_id),
            timestamp: chrono::Utc::now(),
            tenant_id: tenant_id.to_string(),
            findings,
            resources_scanned: summary.resources_scanned,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }
}

/// Run `powderfinger watch` — continuous validation loop.
#[allow(clippy::too_many_arguments)]
pub async fn watch(
    tenant_id: &str,
    subscription: Option<&str>,
    pattern: &str,
    interval: u64,
    snapshot_dir: &str,
    max_snapshots: usize,
    once: bool,
    demo: bool,
) -> Result<()> {
    let cfg = ContinuousConfig {
        tenant_id: tenant_id.into(),
        subscription: subscription.map(String::from),
        pattern: pattern.into(),
        interval_seconds: interval,
        snapshot_dir: PathBuf::from(snapshot_dir),
        max_snapshots,
    };

    println!("╔══ Powderfinger Continuous Validation ══╗");
    println!("║ Tenant:       {}", cfg.tenant_id);
    println!("║ Pattern:      {}", cfg.pattern);
    if let Some(ref sub) = cfg.subscription {
        println!("║ Subscription: {sub}");
    }
    println!("║ Interval:     {}s", cfg.interval_seconds);
    println!("║ Snapshots:    {snapshot_dir}");
    if once {
        println!("║ Mode:         --once (single run)");
    }
    if demo {
        println!("║ ⚠ DEMO MODE:  fabricated sample resources");
    }
    println!("╚═════════════════════════════════════════╝\n");

    let runner = CliRunner {
        agents_dir: "agents".into(),
        demo,
    };
    let mut validator =
        ContinuousValidator::new(cfg, runner).map_err(|e| anyhow::anyhow!("{e}"))?;

    if once {
        let (snap, delta) = validator
            .run_once()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        print_snapshot_summary(&snap);
        if let Some(ref d) = delta {
            print_delta_report(d);
        }
    } else {
        validator.run().await.map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(())
}

fn print_snapshot_summary(snap: &ValidationSnapshot) {
    println!("=== Validation Run: {} ===", snap.run_id);
    println!("  Resources scanned: {}", snap.resources_scanned);
    println!("  Findings:          {}", snap.findings.len());
    println!("  Duration:          {}ms", snap.duration_ms);
}

fn print_delta_report(delta: &DeltaReport) {
    println!(
        "\n=== Delta: {} vs {} ===",
        delta.current_run, delta.baseline_run
    );
    println!("  New findings:      {}", delta.new_findings.len());
    println!("  Resolved:          {}", delta.resolved_findings.len());
    println!("  Regressions:       {}", delta.regressions.len());
    println!("  Unchanged:         {}", delta.unchanged_count);
    if !delta.new_findings.is_empty() {
        println!("\n  ┌─ New findings:");
        for f in &delta.new_findings {
            println!("  │ [{:>8}] {} — {}", f.severity, f.cwe_id, f.title);
        }
        println!("  └─");
    }
    if !delta.regressions.is_empty() {
        println!("\n  ┌─ Regressions:");
        for f in &delta.regressions {
            println!("  │ [{:>8}] {} — {}", f.severity, f.cwe_id, f.title);
        }
        println!("  └─");
    }
    if !delta.resolved_findings.is_empty() {
        println!("\n  ┌─ Resolved:");
        for f in &delta.resolved_findings {
            println!("  │ [{:>8}] {} — {}", f.severity, f.cwe_id, f.title);
        }
        println!("  └─");
    }
    if delta.is_clean() {
        println!("\n  ✓ No new findings or regressions");
    }
}
