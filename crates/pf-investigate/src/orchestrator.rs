//! Investigation orchestrator — runs multi-agent workflows against tenants.

use crate::{InvestigationConfig, InvestigationSummary};
use pf_agent::card::AgentCard;
use pf_agent::context::InvestigationContext;
use pf_types::weakness::Severity;
use pf_workflow::{WorkflowDef, WorkflowResult};

/// Run an investigation against a tenant.
pub async fn run_investigation(
    config: &InvestigationConfig,
) -> Result<(WorkflowResult, InvestigationSummary), String> {
    let span = pf_otel::spans::investigation_span(&config.tenant_id, &config.pattern.to_string());
    let _guard = span.enter();
    let start = std::time::Instant::now();

    // Load agent cards
    let agents_path = std::path::Path::new(&config.agents_dir);
    let cards =
        AgentCard::load_all(agents_path).map_err(|e| format!("Failed to load agents: {e}"))?;

    tracing::info!(
        tenant = %config.tenant_id,
        pattern = %config.pattern,
        agents = cards.len(),
        "Starting investigation"
    );

    // Build investigation context
    let workflow_id = uuid::Uuid::new_v4().to_string();
    let ctx = InvestigationContext::new(&config.tenant_id, &workflow_id);

    // Create workflow definition based on pattern
    let agent_names: Vec<&str> = cards.iter().map(|c| c.name.as_str()).collect();
    let _def = match config.pattern {
        pf_workflow::WorkflowPattern::Pipeline => {
            WorkflowDef::pipeline("investigation", agent_names)
        }
        pf_workflow::WorkflowPattern::Debate if cards.len() >= 3 => WorkflowDef::debate(
            "investigation",
            &cards[0].name,
            &cards[1].name,
            &cards[2].name,
        ),
        pf_workflow::WorkflowPattern::Swarm => WorkflowDef::swarm("investigation", agent_names),
        _ => WorkflowDef::pipeline("investigation", agent_names),
    };

    // TODO: Instantiate real agents from cards + LLM client
    // For now, return a placeholder result
    let duration_ms = start.elapsed().as_millis() as u64;
    let summary = InvestigationSummary {
        tenant_id: config.tenant_id.clone(),
        pattern: config.pattern.clone(),
        resources_scanned: ctx.resources.len(),
        findings_count: ctx.findings.len(),
        critical_count: ctx
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
        high_count: ctx
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count(),
        medium_count: ctx
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Medium)
            .count(),
        low_count: ctx
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Low)
            .count(),
        total_cost_usd: 0.0,
        duration_ms,
    };

    let wf_result = pf_workflow::WorkflowResult {
        workflow_id,
        pattern: config.pattern.clone(),
        agent_results: vec![],
        merged_findings: vec![],
        total_cost_usd: 0.0,
        total_tokens: 0,
        duration_ms,
        status: pf_workflow::WorkflowStatus::Complete,
    };

    Ok((wf_result, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InvestigationConfig;

    #[tokio::test]
    async fn test_run_investigation_no_agents_dir() {
        let config = InvestigationConfig {
            tenant_id: "test-tenant".into(),
            subscription_filter: None,
            resource_group_filter: None,
            pattern: pf_workflow::WorkflowPattern::Pipeline,
            agents_dir: "/nonexistent/agents".into(),
            max_depth: 1,
        };
        let result = run_investigation(&config).await;
        assert!(result.is_err());
    }
}
