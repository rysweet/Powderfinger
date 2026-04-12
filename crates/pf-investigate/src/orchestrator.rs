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
use helpers::{build_workflow_def, count_severity, findings_to_agent_result, sample_resources};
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

    tracing::info!(
        tenant = %config.tenant_id,
        pattern = %config.pattern,
        agents = cards.len(),
        "Starting investigation"
    );

    let workflow_id = uuid::Uuid::new_v4().to_string();
    let mut ctx = InvestigationContext::new(&config.tenant_id, &workflow_id);
    let az_config = config.azure_config_dir.as_deref();

    // 2. Azure resource enumeration (multi-subscription aware)
    let resources = if check_az_auth(az_config).await {
        tracing::info!("Azure CLI authenticated — enumerating real resources");
        let subscriptions = resolve_subscriptions(config, az_config).await;
        enumerate_across_subscriptions(az_config, &subscriptions).await
    } else {
        tracing::info!("Azure CLI not available — using sample resources");
        sample_resources()
    };

    tracing::info!(count = resources.len(), "Resources ready for scanning");

    // 2b. Enrich scannable resources with properties via az resource show
    let enriched = if check_az_auth(az_config).await {
        enrich_resource_properties(&resources, az_config).await
    } else {
        resources
    };

    tracing::info!(count = enriched.len(), "Resources enriched");
    ctx.resources = enriched;

    // 3. Static analysis (always runs)
    let scanner = StaticScanner::new();
    let scan_findings = scanner.scan(&ctx.resources);
    tracing::info!(findings = scan_findings.len(), "Static scan complete");

    for f in &scan_findings {
        ctx.add_finding(f.clone());
    }

    // 4. Build agent instances and run workflow
    let wf_def = build_workflow_def(&cards, &config.pattern);
    let agent_results =
        match build_investigation_agents(&cards, &wf_def.agent_names, az_config).await {
            Ok(agents) => {
                tracing::info!(
                    agents = agents.len(),
                    pattern = %config.pattern,
                    "Running agentic workflow via RustyClawd"
                );
                let wf = engine::run_workflow(&wf_def, &agents, &mut ctx).await;
                wf.agent_results
            }
            Err(e) => {
                tracing::warn!(error = %e, "LLM backend unavailable — static analysis only");
                vec![findings_to_agent_result("static-scanner", &scan_findings)]
            }
        };

    // 5. Build results
    let merged_findings = ctx.findings.clone();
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
        total_cost_usd: agent_results.iter().map(|r| r.cost_usd).sum(),
        duration_ms,
    };

    let wf_result = WorkflowResult {
        workflow_id,
        pattern: config.pattern.clone(),
        agent_results,
        merged_findings,
        total_cost_usd: summary.total_cost_usd,
        total_tokens: 0,
        duration_ms,
        status: WorkflowStatus::Complete,
    };

    tracing::info!(
        resources = summary.resources_scanned,
        findings = summary.findings_count,
        critical = summary.critical_count,
        duration_ms = summary.duration_ms,
        "Investigation complete"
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
        .map_err(|_| "az resource list timed out after 30s".to_string())?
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "orchestrator_tests.rs"]
mod tests;
