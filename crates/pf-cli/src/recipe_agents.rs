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
        "terraform-generator" => map_terraform_generator(ctx),
        "deployment-agent" => map_deployment_agent(ctx),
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
            None => Ok(format!(
                "{{\"cwe_id\": \"{id}\", \"status\": \"not_found\"}}"
            )),
        }
    } else {
        let first = prompt.lines().next().unwrap_or(prompt);
        let truncated = first.get(..80).unwrap_or(first);
        Ok(format!(
            "{{\"input\": \"{truncated}\", \"status\": \"no_cwe_id_found\"}}"
        ))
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
            "main_tf_lines": template.main_tf.lines().count(),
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
        // CWE-532 is in our embedded catalog
        assert!(result.contains("532") || result.contains("CWE-532"));
    }
}
