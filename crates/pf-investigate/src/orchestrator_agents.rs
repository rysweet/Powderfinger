//! Agent construction and subscription resolution helpers for the orchestrator.

use pf_agent::Agent;
use pf_agent::card::AgentCard;
use pf_agent::executor::{InvestigationAgent, build_rustyclawd_client};
use pf_agent::tools::default_registry_with_azure_config;
use std::sync::Arc;

use super::helpers::enumerate_all_subscriptions;
use crate::InvestigationConfig;

/// Build InvestigationAgent instances from agent cards using RustyClawd.
pub(crate) async fn build_investigation_agents(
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

/// Determine which subscriptions to enumerate.
///
/// Uses the explicit filter when provided; otherwise discovers all accessible
/// subscriptions via [`enumerate_all_subscriptions`].
pub(crate) async fn resolve_subscriptions(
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
