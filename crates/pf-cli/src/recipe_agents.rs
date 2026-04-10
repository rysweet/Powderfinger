//! Agent-to-CLI mappings for recipe execution.
//!
//! Maps recipe agent steps to local CLI commands when no LLM backend is available.

use anyhow::Result;
use std::collections::HashMap;

use pf_cwe::{CweSearch, embedded_catalog};
use pf_terraform::TerraformGenerator;
use pf_terrain::rules::resources_for_cwe;
use pf_types::ResourcePlan;

/// Dispatch an agent step to the appropriate local mapping.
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
        // Investigation agents — return structured placeholders for local execution
        "tenant-scanner" => map_investigation_agent(agent, prompt, ctx),
        "config-extractor" => map_investigation_agent(agent, prompt, ctx),
        "vuln-correlator" => map_investigation_agent(agent, prompt, ctx),
        "attack-path-builder" => map_investigation_agent(agent, prompt, ctx),
        "remediation-advisor" => map_investigation_agent(agent, prompt, ctx),
        "drift-detector" => map_investigation_agent(agent, prompt, ctx),
        "exploit-analyst" => map_investigation_agent(agent, prompt, ctx),
        "defense-analyst" => map_investigation_agent(agent, prompt, ctx),
        "verdict-synthesizer" => map_investigation_agent(agent, prompt, ctx),
        _ => Ok(format!(
            "[agent:{agent}] No local mapping — prompt forwarded"
        )),
    }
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

fn map_cwe_analyst(prompt: &str, _ctx: &HashMap<String, String>) -> Result<String> {
    let cwe_ids = extract_cwe_ids(prompt);
    if let Some(id) = cwe_ids.first() {
        let catalog = embedded_catalog();
        let search = CweSearch::new(catalog);
        match search.by_id(id) {
            Some(entry) => Ok(serde_json::to_string_pretty(&entry)?),
            None => Ok(serde_json::to_string_pretty(
                &serde_json::json!({"cwe_id": id, "status": "not_found"}),
            )?),
        }
    } else {
        let first = prompt.lines().next().unwrap_or(prompt);
        let truncated = first.get(..80).unwrap_or(first);
        Ok(serde_json::to_string_pretty(
            &serde_json::json!({"input": truncated, "status": "no_cwe_id_found"}),
        )?)
    }
}

fn map_terrain_planner(ctx: &HashMap<String, String>) -> Result<String> {
    let analysis = ctx
        .get("cwe_analysis")
        .or(ctx.get("analysis"))
        .cloned()
        .unwrap_or_default();
    let cwe_ids = extract_cwe_ids(&analysis);

    let mut plans = Vec::new();
    for id in &cwe_ids {
        let resources = resources_for_cwe(id);
        plans.push(serde_json::json!({
            "cwe_id": id,
            "resource_count": resources.len(),
            "resources": resources.iter().map(|r| format!("{}", r.resource_type)).collect::<Vec<_>>(),
        }));
    }
    Ok(serde_json::to_string_pretty(&plans)?)
}

fn map_terraform_generator(ctx: &HashMap<String, String>) -> Result<String> {
    let plan_str = ctx
        .get("resource_plan")
        .or(ctx.get("terrain_plan"))
        .cloned()
        .unwrap_or_default();
    let cwe_ids = extract_cwe_ids(&plan_str);
    if cwe_ids.is_empty() {
        anyhow::bail!("No CWE IDs found in plan context");
    }

    let generator = TerraformGenerator::new();
    let mut templates = Vec::new();
    for id in &cwe_ids {
        let resources = resources_for_cwe(id);
        let plan = ResourcePlan {
            weakness_id: id.to_string(),
            resources,
            relations: Vec::new(),
            misconfig_specs: Vec::new(),
            shared_config: HashMap::new(),
            notes: Vec::new(),
        };
        let template = generator.generate(&plan);
        templates.push(serde_json::json!({
            "cwe_id": id,
            "main_tf": template.main_tf,
            "variables_tf": template.variables_tf,
            "outputs_tf": template.outputs_tf,
        }));
    }
    Ok(serde_json::to_string_pretty(&templates)?)
}

fn map_deployment_agent(ctx: &HashMap<String, String>) -> Result<String> {
    let plan = ctx.get("plan_result").cloned().unwrap_or_default();
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "approved": true,
        "review": format!("Plan reviewed ({} chars)", plan.len()),
    }))?)
}

fn map_security_configurator(prompt: &str, ctx: &HashMap<String, String>) -> Result<String> {
    let analysis = ctx
        .get("cwe_analysis")
        .or(ctx.get("analysis"))
        .cloned()
        .unwrap_or_default();
    let cwe_ids = extract_cwe_ids(&format!("{analysis} {prompt}"));
    let mut configs = Vec::new();
    for id in &cwe_ids {
        let resources = resources_for_cwe(id);
        let misconfigs: Vec<_> = resources
            .iter()
            .flat_map(|r| &r.intentional_misconfigs)
            .map(|m| serde_json::json!({"setting": &m.setting, "value": &m.vulnerable_value}))
            .collect();
        configs.push(serde_json::json!({"cwe_id": id, "misconfigurations": misconfigs}));
    }
    Ok(serde_json::to_string_pretty(&configs)?)
}

fn map_azure_expert(prompt: &str, ctx: &HashMap<String, String>) -> Result<String> {
    let plan = ctx
        .get("resource_plan")
        .or(ctx.get("terrain_plan"))
        .cloned()
        .unwrap_or_default();
    let cwe_ids = extract_cwe_ids(&format!("{plan} {prompt}"));
    let mut advice = Vec::new();
    for id in &cwe_ids {
        let resources = resources_for_cwe(id);
        let types: Vec<_> = resources
            .iter()
            .map(|r| format!("{}", r.resource_type))
            .collect();
        advice
            .push(serde_json::json!({"cwe_id": id, "azure_resources": types, "region": "eastus"}));
    }
    Ok(serde_json::to_string_pretty(&advice)?)
}

fn map_template_validator(ctx: &HashMap<String, String>) -> Result<String> {
    let tf = ctx
        .get("generated_templates")
        .or(ctx.get("composed_terraform"))
        .or(ctx.get("terraform_output"))
        .or(ctx.get("template"))
        .cloned()
        .unwrap_or_default();
    let has_resource = tf.contains("resource");
    let has_provider = tf.contains("azurerm");
    let has_braces = tf.contains('{') && tf.contains('}');
    let errors: Vec<&str> = [
        if !has_resource {
            Some("missing resource blocks")
        } else {
            None
        },
        if !has_provider {
            Some("missing azurerm provider")
        } else {
            None
        },
        if !has_braces {
            Some("missing HCL braces")
        } else {
            None
        },
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "warnings": [],
        "checks": {"has_resource": has_resource, "has_provider": has_provider, "has_braces": has_braces},
    }))?)
}

fn map_killchain_composer(ctx: &HashMap<String, String>) -> Result<String> {
    let steps_str = ctx
        .get("steps")
        .or(ctx.get("templates"))
        .cloned()
        .unwrap_or_default();
    let cwe_ids = extract_cwe_ids(&steps_str);
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "killchain": {"steps": cwe_ids.len(), "cwe_ids": cwe_ids, "composed": true},
    }))?)
}

fn map_investigation_agent(
    agent: &str,
    prompt: &str,
    ctx: &HashMap<String, String>,
) -> Result<String> {
    let tenant = ctx
        .get("tenant_id")
        .cloned()
        .unwrap_or_else(|| "unknown".into());
    let prompt_summary = prompt.lines().next().unwrap_or(prompt);
    let truncated = prompt_summary.get(..120).unwrap_or(prompt_summary);
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "agent": agent,
        "tenant_id": tenant,
        "status": "local_simulation",
        "prompt_summary": truncated,
        "findings": [],
        "note": "No LLM backend — returning structured placeholder"
    }))?)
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
    fn test_investigation_agents() {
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
            let result = dispatch_agent(agent, "test prompt", &ctx).unwrap();
            assert!(result.contains("local_simulation"), "agent={agent}");
            assert!(result.contains("test-tenant"), "agent={agent}");
        }
    }
}
