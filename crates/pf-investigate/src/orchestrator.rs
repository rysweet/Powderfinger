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
    build_workflow_def, check_az_auth, count_severity, enumerate_across_subscriptions,
    enumerate_all_subscriptions, findings_to_agent_result, publish_agent_results, sample_resources,
    save_snapshot, select_debate_agents, select_specialists,
};
use pf_agent::Agent;
use pf_agent::card::AgentCard;
use pf_agent::context::InvestigationContext;
use pf_agent::executor::{InvestigationAgent, build_rustyclawd_client};
use pf_agent::tools::default_registry_with_azure_config;
use pf_types::weakness::Severity;
use pf_workflow::{WorkflowResult, WorkflowStatus, engine};
use std::sync::Arc;

/// Resolve the agents directory by searching standard locations.
///
/// Order: explicit config value → `./agents` → repo-root `agents/` →
/// fallback to `"agents"` (relative to cwd).
pub fn resolve_agents_dir(configured: &str) -> String {
    let p = std::path::Path::new(configured);
    // Absolute paths are returned as-is — the caller decides whether to fail.
    if p.is_absolute() {
        return configured.to_string();
    }
    if p.is_dir() {
        return configured.to_string();
    }
    // Try repo-root `agents/` via CARGO_MANIFEST_DIR or common ancestor
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        let repo_agents = std::path::Path::new(&manifest)
            .parent()
            .and_then(|p| p.parent())
            .map(|root| root.join("agents"));
        if let Some(dir) = repo_agents
            && dir.is_dir()
        {
            return dir.to_string_lossy().into_owned();
        }
    }
    // Fallback: return as-is and let caller handle the error
    configured.to_string()
}

/// Run an investigation against a tenant.
pub async fn run_investigation(
    config: &InvestigationConfig,
) -> Result<(WorkflowResult, InvestigationSummary), String> {
    let span = pf_otel::spans::investigation_span(&config.tenant_id, &config.pattern.to_string());
    let _guard = span.enter();
    let start = std::time::Instant::now();

    // 1. Load agent cards
    let resolved = resolve_agents_dir(&config.agents_dir);
    let agents_path = std::path::Path::new(&resolved);
    let cards =
        AgentCard::load_all(agents_path).map_err(|e| format!("Failed to load agents: {e}"))?;

    tracing::info!(tenant = %config.tenant_id, pattern = %config.pattern, agents = cards.len(), "Starting investigation");

    let workflow_id = uuid::Uuid::new_v4().to_string();
    let mut ctx = InvestigationContext::new(&config.tenant_id, &workflow_id);

    // Load cross-run memory (graceful degradation — warn and continue on failure)
    let memory_store = pf_workflow::memory::MemoryStore::default_db_path()
        .and_then(pf_workflow::memory::MemoryStore::open)
        .map_err(|e| tracing::warn!(error = %e, "Memory store unavailable, continuing without"))
        .ok();
    if let Some(ref store) = memory_store {
        let query = pf_workflow::memory::MemoryQuery::default();
        match store.query_for_tenant(&config.tenant_id, &query) {
            Ok(entries) if !entries.is_empty() => {
                let prompt_ctx =
                    pf_workflow::memory::MemoryStore::format_for_prompt(&entries, 2000);
                ctx.metadata.insert("memory.context.v1".into(), prompt_ctx);
                tracing::info!(
                    entries = entries.len(),
                    "Loaded cross-run memory for tenant"
                );
            }
            Ok(_) => tracing::debug!("No prior memory entries for tenant"),
            Err(e) => {
                tracing::warn!(error = %e, "Failed to query memory store, continuing without")
            }
        }
    }

    let az_config = config.azure_config_dir.as_deref();
    let az_available = check_az_auth(az_config).await;

    // 2. Azure resource enumeration (multi-subscription aware)
    let resources = if az_available {
        let subscriptions = resolve_subscriptions(config, az_config).await;
        let raw = enumerate_across_subscriptions(az_config, &subscriptions, config.demo_mode).await;
        if let Some(rgs) = &config.resource_group_filter {
            let lowered: Vec<String> = rgs.iter().map(|s| s.to_lowercase()).collect();
            let before = raw.len();
            let filtered: Vec<_> = raw
                .into_iter()
                .filter(|r| {
                    lowered
                        .iter()
                        .any(|rg| r.resource_group.to_lowercase() == *rg)
                })
                .collect();
            tracing::info!(
                before,
                after = filtered.len(),
                groups = ?rgs,
                "Filtered resources by resource-group"
            );
            filtered
        } else {
            raw
        }
    } else if config.demo_mode {
        tracing::warn!(
            "Azure CLI not available — demo_mode=true, using SYNTHETIC sample resources"
        );
        sample_resources()
    } else {
        tracing::error!(
            "Azure CLI not available and demo_mode=false — investigation will produce \
             no findings. Authenticate with `az login` or pass --demo for tutorial mode."
        );
        Vec::new()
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

    // Compute agentic success rate (excluding the "static-scanner" pseudo-agent)
    let agentic_results: Vec<_> = all_agent_results
        .iter()
        .filter(|r| r.agent_name != "static-scanner")
        .collect();
    let agentic_success_rate = if agentic_results.is_empty() {
        None
    } else {
        let total = agentic_results.len() as f64;
        let succeeded = agentic_results
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    pf_agent::result::AgentStatus::Success
                        | pf_agent::result::AgentStatus::PartialSuccess
                )
            })
            .count() as f64;
        let rate = succeeded / total;
        if rate == 0.0 {
            tracing::error!(
                agent_count = agentic_results.len(),
                "All agentic agents failed — 0% success rate"
            );
        }
        Some(rate)
    };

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
        agentic_success_rate,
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

    // Store findings and extracted learnings as cross-run memory entries
    if let Some(store) = memory_store {
        let entries = pf_workflow::memory::MemoryStore::entries_from_findings(
            &config.tenant_id,
            &wf_result.merged_findings,
        );
        let learnings = pf_workflow::memory_extract::extract_learnings(
            &config.tenant_id,
            &wf_result.merged_findings,
        );
        let all_memory: Vec<_> = entries.into_iter().chain(learnings).collect();
        if !all_memory.is_empty() {
            match store.store_batch(&all_memory) {
                Ok(count) => {
                    tracing::info!(count, "Stored findings and learnings as cross-run memory");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to store cross-run memory");
                }
            }
        }
    }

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

#[cfg(test)]
#[path = "orchestrator_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "orchestrator_helpers_tests.rs"]
mod helpers_tests;
