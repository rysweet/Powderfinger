//! Agent-to-CLI mappings for recipe execution.
//!
//! Maps recipe agent steps to local CLI commands when no LLM backend is available,
//! or dispatches investigation agents to RustyClawd-backed LLM execution.

use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use pf_agent::Agent;
use pf_agent::card::AgentCard;
use pf_agent::context::{AzureResource, InvestigationContext};
use pf_agent::executor::{InvestigationAgent, build_rustyclawd_client};
use pf_agent::tools::default_registry_with_azure_config;

use crate::recipe_agent_maps::*;

/// Investigation agent names that should use the LLM backend.
const INVESTIGATION_AGENTS: &[&str] = &[
    "tenant-scanner",
    "config-extractor",
    "vuln-correlator",
    "attack-path-builder",
    "remediation-advisor",
    "drift-detector",
    "exploit-analyst",
    "defense-analyst",
    "verdict-synthesizer",
];

/// Dispatch an agent step — sync version for non-investigation agents.
pub fn dispatch_agent(agent: &str, prompt: &str, ctx: &HashMap<String, String>) -> Result<String> {
    match agent {
        "cwe-analyst" => map_cwe_analyst(prompt, ctx),
        "terrain-planner" => map_terrain_planner(ctx),
        "terraform-generator" | "terraform-expert" => map_terraform_generator(ctx),
        "deployment-agent" => map_deployment_agent(ctx),
        "security-configurator" => map_security_configurator(prompt, ctx),
        "azure-expert" => map_azure_expert(prompt, ctx),
        "template-validator" | "validation-agent" => map_template_validator(ctx),
        "killchain-composer" => map_killchain_composer(ctx),
        a if INVESTIGATION_AGENTS.contains(&a) => {
            anyhow::bail!(
                "Investigation agent '{a}' requires async dispatch — use dispatch_investigation_agent()"
            )
        }
        _ => Ok(format!(
            "[agent:{agent}] No local mapping — prompt forwarded"
        )),
    }
}

/// Dispatch an investigation agent via RustyClawd LLM backend.
///
/// Loads the agent's markdown card, builds a RustyClawd client, injects
/// Azure resource context, and runs the full ReAct tool loop.
pub async fn dispatch_investigation_agent(
    agent_name: &str,
    prompt: &str,
    ctx: &HashMap<String, String>,
    agents_dir: &Path,
) -> Result<String> {
    // Load agent card
    let card_path = agents_dir.join(format!("{agent_name}.md"));
    let card = AgentCard::from_file(&card_path)
        .map_err(|e| anyhow::anyhow!("Cannot load agent card for {agent_name}: {e}"))?;

    // Build RustyClawd client
    let client = build_rustyclawd_client()
        .await
        .map_err(|e| anyhow::anyhow!("No LLM backend: {e}"))?;
    let client = Arc::new(client);

    // Build tool registry
    let config_dir = ctx
        .get("azure_config_dir")
        .cloned()
        .or_else(|| std::env::var("AZURE_CONFIG_DIR").ok());
    let tools = Arc::new(default_registry_with_azure_config(config_dir));

    // Build investigation context
    let tenant_id = ctx
        .get("tenant_id")
        .cloned()
        .unwrap_or_else(|| "unknown".into());
    let mut inv_ctx = InvestigationContext::new(&tenant_id, "recipe");

    // Parse resources from context if provided
    if let Some(resources_json) = ctx.get("resources")
        && let Ok(resources) = serde_json::from_str::<Vec<AzureResource>>(resources_json)
    {
        inv_ctx.resources = resources;
    }

    // Add prior findings if available
    if let Some(prior) = ctx.get("prior_findings").or(ctx.get("output")) {
        inv_ctx
            .metadata
            .insert("prior_output".to_string(), prior.clone());
    }

    // Add investigation focus from prompt
    if !prompt.is_empty() {
        inv_ctx
            .metadata
            .insert("investigation_focus".to_string(), prompt.to_string());
    }

    // Create and execute the agent
    let investigation_agent = InvestigationAgent::new(card, client, tools);
    let result = investigation_agent.execute(&inv_ctx).await?;

    // Return serialized result
    Ok(serde_json::to_string_pretty(&result)?)
}

/// Check if an agent name is an investigation agent.
pub fn is_investigation_agent(name: &str) -> bool {
    INVESTIGATION_AGENTS.contains(&name)
}

/// Extract CWE-NNN identifiers from text without regex.
pub fn extract_cwe_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let bytes = text.as_bytes();
    let prefix = b"CWE-";
    let mut i = 0;
    while i + 4 < bytes.len() {
        if &bytes[i..i + 4] == prefix {
            let start = i;
            i += 4;
            let num_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > num_start {
                ids.push(String::from_utf8_lossy(&bytes[start..i]).to_string());
            }
        } else {
            i += 1;
        }
    }
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_cwe_ids() {
        let ids = extract_cwe_ids("CWE-532 and CWE-79 are relevant");
        assert_eq!(ids, vec!["CWE-532", "CWE-79"]);
    }

    #[test]
    fn test_extract_cwe_ids_empty() {
        let ids = extract_cwe_ids("no cwe here");
        assert!(ids.is_empty());
    }

    #[test]
    fn test_dispatch_known_agent() {
        let ctx = HashMap::new();
        let result = dispatch_agent("deployment-agent", "", &ctx).unwrap();
        assert!(result.contains("approved"));
    }

    #[test]
    fn test_dispatch_unknown_agent() {
        let ctx = HashMap::new();
        let result = dispatch_agent("unknown-agent", "hello", &ctx).unwrap();
        assert!(result.contains("No local mapping"));
    }

    #[test]
    fn test_cwe_analyst_with_known_cwe() {
        let ctx = HashMap::new();
        let result = dispatch_agent("cwe-analyst", "Analyze CWE-532", &ctx).unwrap();
        assert!(result.contains("532") || result.contains("CWE-532"));
    }

    #[test]
    fn test_security_configurator() {
        let mut ctx = HashMap::new();
        ctx.insert("cwe_analysis".into(), "CWE-532 log exposure".into());
        let result = dispatch_agent("security-configurator", "configure", &ctx).unwrap();
        assert!(result.contains("CWE-532"));
    }

    #[test]
    fn test_azure_expert() {
        let mut ctx = HashMap::new();
        ctx.insert("resource_plan".into(), "CWE-79 xss webapp".into());
        let result = dispatch_agent("azure-expert", "advise", &ctx).unwrap();
        assert!(result.contains("CWE-79"));
    }

    #[test]
    fn test_template_validator() {
        let mut ctx = HashMap::new();
        ctx.insert(
            "terraform_output".into(),
            "resource \"azurerm_resource_group\" \"rg\" { name = \"rg\" location = \"eastus\" }"
                .into(),
        );
        let result = dispatch_agent("template-validator", "", &ctx).unwrap();
        assert!(result.contains("\"valid\": true"));
        assert!(result.contains("\"errors\": []"));
    }

    #[test]
    fn test_template_validator_generated_templates_key() {
        let mut ctx = HashMap::new();
        ctx.insert(
            "generated_templates".into(),
            "resource \"azurerm_linux_web_app\" \"app\" { }".into(),
        );
        let result = dispatch_agent("template-validator", "", &ctx).unwrap();
        assert!(result.contains("\"valid\""));
    }

    #[test]
    fn test_killchain_composer() {
        let mut ctx = HashMap::new();
        ctx.insert("steps".into(), "CWE-532 then CWE-79".into());
        let result = dispatch_agent("killchain-composer", "", &ctx).unwrap();
        assert!(result.contains("composed"));
    }

    #[test]
    fn test_terraform_expert_alias() {
        let mut ctx = HashMap::new();
        ctx.insert("resource_plan".into(), "CWE-532 log exposure".into());
        let result = dispatch_agent("terraform-expert", "", &ctx).unwrap();
        assert!(result.contains("main_tf"));
    }

    #[test]
    fn test_terraform_generator_empty_context_errors() {
        let ctx = HashMap::new();
        let result = dispatch_agent("terraform-generator", "", &ctx);
        assert!(
            result.is_err(),
            "Should error on empty context with no CWE IDs"
        );
    }

    #[test]
    fn test_investigation_agents_require_async() {
        let mut ctx = HashMap::new();
        ctx.insert("tenant_id".into(), "test-tenant".into());
        for agent in &[
            "tenant-scanner",
            "config-extractor",
            "vuln-correlator",
            "attack-path-builder",
            "remediation-advisor",
            "drift-detector",
            "exploit-analyst",
            "defense-analyst",
            "verdict-synthesizer",
        ] {
            let result = dispatch_agent(agent, "test prompt", &ctx);
            assert!(
                result.is_err(),
                "agent={agent} should require async dispatch"
            );
        }
    }

    #[test]
    fn test_is_investigation_agent() {
        assert!(is_investigation_agent("tenant-scanner"));
        assert!(is_investigation_agent("exploit-analyst"));
        assert!(!is_investigation_agent("cwe-analyst"));
        assert!(!is_investigation_agent("terraform-generator"));
    }
}
