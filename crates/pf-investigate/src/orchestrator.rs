//! Investigation orchestrator — runs multi-agent workflows against tenants.
//!
//! Execution model:
//! 1. Enumerate Azure resources via az CLI
//! 2. Enrich with resource properties
//! 3. Static scanner for pattern-based findings
//! 4. RustyClawd-backed LLM agents via pf_workflow patterns
//! 5. Merge static + agentic findings

#[path = "orchestrator_helpers.rs"]
mod helpers;

use crate::enrichment::enrich_resource_properties;
use crate::scanner::StaticScanner;
use crate::{InvestigationConfig, InvestigationSummary};
use helpers::{
    build_workflow_def, count_severity, findings_to_agent_result, publish_agent_results,
    sample_resources, save_snapshot, select_debate_agents, select_specialists,
};
use pf_agent::Agent;
use pf_agent::card::AgentCard;
use pf_agent::context::{AzureResource, InvestigationContext};
use pf_agent::executor::{InvestigationAgent, build_rustyclawd_client};
use pf_agent::tools::default_registry_with_azure_config;
use pf_types::weakness::Severity;
use pf_workflow::{WorkflowResult, WorkflowStatus, engine};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const AZ_TIMEOUT: Duration = Duration::from_secs(120);

/// Run an investigation against a tenant.
pub async fn run_investigation(
    config: &InvestigationConfig,
) -> Result<(WorkflowResult, InvestigationSummary), String> {
    let span = pf_otel::spans::investigation_span(&config.tenant_id, &config.pattern.to_string());
    let _guard = span.enter();
    let start = std::time::Instant::now();

    // 1. Load agent cards
    let agents_path = std::path::Path::new(&config.agents_dir);
    let cards =
        AgentCard::load_all(agents_path).map_err(|e| format!("Failed to load agents: {e}"))?;

    tracing::info!(tenant = %config.tenant_id, pattern = %config.pattern, agents = cards.len(), "Starting investigation");

    let workflow_id = uuid::Uuid::new_v4().to_string();
    let mut ctx = InvestigationContext::new(&config.tenant_id, &workflow_id);
    let az_config = config.azure_config_dir.as_deref();
    let az_available = check_az_auth(az_config).await;

    // 2. Azure resource enumeration (multi-subscription aware)
    let resources = if az_available {
        let subscriptions = resolve_subscriptions(config, az_config).await;
        enumerate_across_subscriptions(az_config, &subscriptions).await
    } else {
        tracing::info!("Azure CLI not available — using sample resources");
        sample_resources()
    };

    // 2b. Enrich scannable resources with properties
    let enriched = if az_available {
        enrich_resource_properties(&resources, az_config).await
    } else {
        resources
    };
    tracing::info!(count = enriched.len(), "Resources enumerated and enriched");
    ctx.resources = enriched;

    // 3. Static analysis (always runs)
    let bus = config.message_bus.clone();
    if let Some(ref b) = bus {
        b.publish_phase("static-scan", 0);
    }
    let scanner = StaticScanner::new();
    let scan_findings = scanner.scan(&ctx.resources);
    tracing::info!(findings = scan_findings.len(), "Static scan complete");
    for f in &scan_findings {
        if let Some(ref b) = bus {
            b.publish_finding("static-scanner", "static-scan", f.clone());
        }
        ctx.add_finding(f.clone());
    }

    // 4. Build agent instances and run workflow (Phase 2: Agentic Swarm)
    let wf_def = build_workflow_def(&cards, &config.pattern);
    let mut all_agent_results = vec![findings_to_agent_result("static-scanner", &scan_findings)];
    if let Some(ref b) = bus {
        b.publish_phase("agentic-swarm", wf_def.agent_names.len());
    }

    match build_investigation_agents(&cards, &wf_def.agent_names, az_config).await {
        Ok(agents) => {
            tracing::info!(
                agents = agents.len(),
                "Phase 2: Agentic swarm via RustyClawd"
            );
            let wf = engine::run_workflow(&wf_def, &agents, &mut ctx).await;
            publish_agent_results(&bus, &wf.agent_results, "agentic-swarm");
            all_agent_results.extend(wf.agent_results);

            // Phase 3: Triage initial findings to identify deep-dive targets
            let triaged = crate::phases::run_triage(&all_agent_results);
            let targets = crate::phases::select_deepdive_targets(&triaged, 5);
            let needs_xval = crate::phases::needs_cross_validation(&triaged);
            let raw: usize = all_agent_results.iter().map(|r| r.findings.len()).sum();
            tracing::info!(
                raw,
                triaged = triaged.len(),
                targets = targets.len(),
                "Phase 3: Triage"
            );

            // Phase 4: Targeted deep-dive on critical findings
            if !targets.is_empty() && config.max_depth > 1 {
                let deepdive_context = crate::phases::findings_as_context(&triaged);
                ctx.metadata
                    .insert("prior_findings".into(), deepdive_context);

                let specialist_names: Vec<String> = select_specialists(&cards, &targets);
                match build_investigation_agents(&cards, &specialist_names, az_config).await {
                    Ok(specialists) => {
                        tracing::info!(
                            specialists = specialists.len(),
                            "Phase 4: Running targeted deep-dive"
                        );
                        let spec_def = pf_workflow::WorkflowDef::swarm(
                            "deep-dive",
                            specialist_names.iter().map(|s| s.as_str()).collect(),
                        );
                        let spec_wf = engine::run_workflow(&spec_def, &specialists, &mut ctx).await;
                        publish_agent_results(&bus, &spec_wf.agent_results, "deep-dive");
                        all_agent_results.extend(spec_wf.agent_results);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Phase 4: Failed to build specialists, skipping deep-dive");
                    }
                }
            }

            // Phase 4b: Cross-validation for high-sev single-agent findings
            if !needs_xval.is_empty() && config.max_depth > 1 && cards.len() >= 3 {
                let xval_ctx: Vec<_> = needs_xval
                    .iter()
                    .map(|f| format!("{}: {}", f.finding.cwe_id, f.finding.title))
                    .collect();
                ctx.metadata
                    .insert("cross_validate".into(), xval_ctx.join("; "));
                let [pro, con, synth] = select_debate_agents(&cards);
                let debate_names = vec![pro.clone(), con.clone(), synth.clone()];
                match build_investigation_agents(&cards, &debate_names, az_config).await {
                    Ok(validators) => {
                        tracing::info!(disputed = needs_xval.len(), "Phase 4b: Cross-validating");
                        let xval_def = pf_workflow::WorkflowDef::debate(
                            "cross-validation",
                            &pro,
                            &con,
                            &synth,
                        );
                        let xval_wf = engine::run_workflow(&xval_def, &validators, &mut ctx).await;
                        publish_agent_results(&bus, &xval_wf.agent_results, "cross-validation");
                        all_agent_results.extend(xval_wf.agent_results);
                    }
                    Err(e) => tracing::warn!(error = %e, "Phase 4b: Skipping cross-validation"),
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "LLM backend unavailable — static analysis only");
        }
    };

    // Phase 5: Final triage with all results
    let final_triaged = crate::phases::run_triage(&all_agent_results);
    let merged_findings: Vec<pf_agent::context::Finding> =
        final_triaged.iter().map(|m| m.finding.clone()).collect();
    let duration_ms = start.elapsed().as_millis() as u64;

    let summary = InvestigationSummary {
        tenant_id: config.tenant_id.clone(),
        pattern: config.pattern.clone(),
        resources_scanned: ctx.resources.len(),
        findings_count: merged_findings.len(),
        critical_count: count_severity(&merged_findings, Severity::Critical),
        high_count: count_severity(&merged_findings, Severity::High),
        medium_count: count_severity(&merged_findings, Severity::Medium),
        low_count: count_severity(&merged_findings, Severity::Low),
        total_cost_usd: all_agent_results.iter().map(|r| r.cost_usd).sum(),
        duration_ms,
    };

    let total_tokens: u64 = all_agent_results
        .iter()
        .map(|r| u64::from(r.total_tokens()))
        .sum();

    let wf_result = WorkflowResult {
        workflow_id,
        pattern: config.pattern.clone(),
        agent_results: all_agent_results,
        merged_findings,
        total_cost_usd: summary.total_cost_usd,
        total_tokens,
        duration_ms,
        status: WorkflowStatus::Complete,
    };

    tracing::info!(
        resources = summary.resources_scanned,
        findings = summary.findings_count,
        critical = summary.critical_count,
        "Investigation complete ({}ms)",
        summary.duration_ms,
    );

    save_snapshot(
        config,
        &summary,
        &wf_result.merged_findings,
        total_tokens,
        wf_result.agent_results.len(),
    );

    Ok((wf_result, summary))
}

/// Build InvestigationAgent instances from agent cards using RustyClawd.
async fn build_investigation_agents(
    cards: &[AgentCard],
    agent_names: &[String],
    azure_config_dir: Option<&str>,
) -> Result<Vec<Box<dyn Agent>>, String> {
    let client = Arc::new(build_rustyclawd_client().await?);
    let tools = Arc::new(default_registry_with_azure_config(
        azure_config_dir.map(|s| s.to_string()),
    ));

    let mut agents: Vec<Box<dyn Agent>> = Vec::new();
    for name in agent_names {
        if let Some(card) = cards.iter().find(|c| c.name == *name) {
            agents.push(Box::new(InvestigationAgent::new(
                card.clone(),
                client.clone(),
                tools.clone(),
            )));
        } else {
            tracing::warn!(agent = %name, "Agent card not found, skipping");
        }
    }

    if agents.is_empty() {
        return Err("No agent cards matched workflow definition".into());
    }
    Ok(agents)
}

// ---------------------------------------------------------------------------
// Subscription discovery & resource enumeration
// ---------------------------------------------------------------------------

/// Determine which subscriptions to enumerate.
///
/// Uses the explicit filter when provided; otherwise discovers all accessible
/// subscriptions via [`enumerate_all_subscriptions`].
async fn resolve_subscriptions(
    config: &InvestigationConfig,
    az_config: Option<&str>,
) -> Vec<String> {
    if let Some(ref subs) = config.subscription_filter
        && !subs.is_empty()
    {
        return subs.clone();
    }
    let discovered = enumerate_all_subscriptions(az_config).await;
    tracing::info!(count = discovered.len(), "Discovered subscriptions");
    discovered
}

/// List all accessible subscription IDs via `az account list`.
///
/// Returns an empty vec when az CLI is unavailable or fails.
pub async fn enumerate_all_subscriptions(config_dir: Option<&str>) -> Vec<String> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["account", "list", "--output", "json", "--query", "[].id"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    let output = match tokio::time::timeout(AZ_TIMEOUT, cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<Vec<String>>(&stdout).unwrap_or_default()
}

/// Enumerate resources across multiple subscriptions, merging results.
async fn enumerate_across_subscriptions(
    az_config: Option<&str>,
    subscriptions: &[String],
) -> Vec<AzureResource> {
    if subscriptions.is_empty() {
        // No subscriptions resolved — try a bare enumeration (default sub).
        return match enumerate_azure_resources(az_config, None).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "Azure enumeration failed, falling back to samples");
                sample_resources()
            }
        };
    }

    let mut all = Vec::new();
    for sub in subscriptions {
        match enumerate_azure_resources(az_config, Some(sub)).await {
            Ok(r) => {
                tracing::info!(subscription = %sub, count = r.len(), "Enumerated resources");
                all.extend(r);
            }
            Err(e) => {
                tracing::warn!(subscription = %sub, error = %e, "Subscription enumeration failed");
            }
        }
    }
    if all.is_empty() {
        tracing::warn!("No resources found across subscriptions, falling back to samples");
        sample_resources()
    } else {
        all
    }
}

/// Check if az CLI is available and authenticated.
async fn check_az_auth(config_dir: Option<&str>) -> bool {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["account", "show", "--output", "json"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    match tokio::time::timeout(AZ_TIMEOUT, cmd.output()).await {
        Ok(Ok(output)) => output.status.success(),
        _ => false,
    }
}

/// Enumerate resources from Azure using `az resource list`.
async fn enumerate_azure_resources(
    config_dir: Option<&str>,
    subscription: Option<&str>,
) -> Result<Vec<AzureResource>, String> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["resource", "list", "--output", "json"]);
    if let Some(sub) = subscription {
        cmd.args(["--subscription", sub]);
    }
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }

    let output = tokio::time::timeout(AZ_TIMEOUT, cmd.output())
        .await
        .map_err(|_| format!("az resource list timed out after {}s", AZ_TIMEOUT.as_secs()))?
        .map_err(|e| format!("Failed to run az CLI: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("az resource list failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let raw: Vec<serde_json::Value> =
        serde_json::from_str(&stdout).map_err(|e| format!("Failed to parse az output: {e}"))?;

    Ok(raw
        .iter()
        .filter_map(|v| {
            Some(AzureResource {
                resource_id: v.get("id")?.as_str()?.to_string(),
                resource_type: v.get("type")?.as_str()?.to_string(),
                name: v.get("name")?.as_str()?.to_string(),
                resource_group: v
                    .get("resourceGroup")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                location: v
                    .get("location")
                    .and_then(|l| l.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                properties: HashMap::new(),
            })
        })
        .collect())
}

#[cfg(test)]
#[path = "orchestrator_tests.rs"]
mod tests;
