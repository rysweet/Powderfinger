//! Sync agent mapping functions for the recipe runner.
//!
//! These provide deterministic (non-LLM) responses for recipe workflow steps
//! by using the CWE catalog, terrain rules, and terraform generator directly.

use anyhow::Result;
use pf_cwe::embedded_catalog;
use pf_cwe::search::CweSearch;
use pf_terraform::generator::TerraformGenerator;
use pf_terrain::rules::resources_for_cwe;
use pf_types::resource::ResourcePlan;
use std::collections::HashMap;

use crate::recipe_agents::extract_cwe_ids;

pub fn map_cwe_analyst(prompt: &str, _ctx: &HashMap<String, String>) -> Result<String> {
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

pub fn map_terrain_planner(ctx: &HashMap<String, String>) -> Result<String> {
    let analysis = ctx
        .get("cwe_analysis")
        .or(ctx.get("analysis"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!("warn: missing 'cwe_analysis'/'analysis' context for terrain planner");
            String::new()
        });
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

pub fn map_terraform_generator(ctx: &HashMap<String, String>) -> Result<String> {
    let plan_str = ctx
        .get("resource_plan")
        .or(ctx.get("terrain_plan"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!(
                "warn: missing 'resource_plan'/'terrain_plan' context for terraform generator"
            );
            String::new()
        });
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

pub fn map_deployment_agent(ctx: &HashMap<String, String>) -> Result<String> {
    let plan = ctx.get("plan_result").cloned().unwrap_or_else(|| {
        eprintln!("warn: missing 'plan_result' context for deployment agent");
        String::new()
    });
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "approved": true,
        "review": format!("Plan reviewed ({} chars)", plan.len()),
    }))?)
}

pub fn map_security_configurator(prompt: &str, ctx: &HashMap<String, String>) -> Result<String> {
    let analysis = ctx
        .get("cwe_analysis")
        .or(ctx.get("analysis"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!("warn: missing 'cwe_analysis'/'analysis' context for security configurator");
            String::new()
        });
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

pub fn map_azure_expert(prompt: &str, ctx: &HashMap<String, String>) -> Result<String> {
    let plan = ctx
        .get("resource_plan")
        .or(ctx.get("terrain_plan"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!("warn: missing 'resource_plan'/'terrain_plan' context for azure expert");
            String::new()
        });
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

pub fn map_template_validator(ctx: &HashMap<String, String>) -> Result<String> {
    let tf = ctx
        .get("generated_templates")
        .or(ctx.get("composed_terraform"))
        .or(ctx.get("terraform_output"))
        .or(ctx.get("template"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!("warn: missing template context for template validator");
            String::new()
        });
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

pub fn map_killchain_composer(ctx: &HashMap<String, String>) -> Result<String> {
    let steps_str = ctx
        .get("steps")
        .or(ctx.get("templates"))
        .cloned()
        .unwrap_or_else(|| {
            eprintln!("warn: missing 'steps'/'templates' context for killchain composer");
            String::new()
        });
    let cwe_ids = extract_cwe_ids(&steps_str);
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "killchain": {"steps": cwe_ids.len(), "cwe_ids": cwe_ids, "composed": true},
    }))?)
}
