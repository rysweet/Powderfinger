use pf_types::terraform::TerraformTemplate;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum MergeError {
    #[error("No templates to merge")]
    Empty,
}

/// Merges multiple TerraformTemplates into a single combined template
#[derive(Debug, Clone)]
pub struct TemplateMerger {
    killchain_name: String,
}

impl TemplateMerger {
    pub fn new(name: &str) -> Self {
        Self {
            killchain_name: name.to_string(),
        }
    }

    /// Merge multiple templates into one combined template
    pub fn merge(&self, templates: &[&TerraformTemplate]) -> Result<TerraformTemplate, MergeError> {
        if templates.is_empty() {
            return Err(MergeError::Empty);
        }

        let header = format!(
            "# Composed Killchain: {}\n# Steps: {}\n\n",
            self.killchain_name,
            templates.len()
        );

        // Merge main.tf sections with step separators, scoping resource names
        let main_sections: Vec<String> = templates
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let scoped = scope_resource_names(&t.main_tf, i + 1);
                format!("# === Step {} ===\n{}\n", i + 1, scoped)
            })
            .collect();

        let raw_main = format!("{}{}", header, main_sections.join("\n"));
        let main_tf = dedup_resources(&raw_main);

        // Deduplicate variables
        let variables_tf = dedup_variables(templates);

        // For merged killchains, only keep outputs from step 1 since later steps
        // have scoped resource names that wouldn't match the output references.
        if templates.len() > 1 {
            let dropped = templates[1..]
                .iter()
                .filter(|t| !t.outputs_tf.is_empty())
                .count();
            if dropped > 0 {
                tracing::warn!(
                    "Merged killchain: dropping outputs from {dropped} later step(s) \
                     (scoped resource names don't match output refs)"
                );
            }
        }
        let outputs_tf = templates[0].outputs_tf.clone();

        // Merge tfvars
        let mut combined_vars = std::collections::HashMap::new();
        for t in templates {
            for (k, v) in &t.tfvars {
                combined_vars.insert(k.clone(), v.clone());
            }
        }

        // Use the longest providers_tf (the one with azuread is always longer)
        let providers_tf = templates
            .iter()
            .map(|t| &t.providers_tf)
            .max_by_key(|p| p.len())
            .cloned()
            .unwrap_or_default();

        Ok(TerraformTemplate {
            main_tf,
            variables_tf,
            outputs_tf,
            providers_tf,
            tfvars: combined_vars,
            provider_version: "~> 4.0".to_string(),
        })
    }
}

/// Scope resource names by appending step number to avoid duplicates.
fn scope_resource_names(hcl: &str, step: usize) -> String {
    if step == 1 {
        return hcl.to_string();
    }
    let suffix = format!("_s{step}");
    hcl.replace("\"killchain\"", &format!("\"killchain{suffix}\""))
        .replace("\"vulnerable\"", &format!("\"vulnerable{suffix}\""))
        .replace("\"plan\"", &format!("\"plan{suffix}\""))
        .replace("\"funcstore\"", &format!("\"funcstore{suffix}\""))
        .replace("\"suffix\"", &format!("\"suffix{suffix}\""))
        .replace(".killchain.", &format!(".killchain{suffix}."))
        .replace(".vulnerable.", &format!(".vulnerable{suffix}."))
        .replace(".plan.", &format!(".plan{suffix}."))
        .replace(".funcstore.", &format!(".funcstore{suffix}."))
        .replace(".suffix.", &format!(".suffix{suffix}."))
}

/// Deduplicate variable blocks — keep first definition of each variable name.
fn dedup_variables(templates: &[&TerraformTemplate]) -> String {
    let mut seen = HashSet::new();
    let mut blocks = Vec::new();
    for t in templates {
        for block in t.variables_tf.split("\n\n") {
            let trimmed = block.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(name) = extract_block_name(trimmed, "variable")
                && seen.insert(name)
            {
                blocks.push(trimmed.to_string());
            }
        }
    }
    blocks.join("\n\n")
}

/// Extract the name from a Terraform block like `variable "foo" {` or `output "bar" {`.
fn extract_block_name(block: &str, keyword: &str) -> Option<String> {
    let prefix = format!("{keyword} \"");
    if let Some(start) = block.find(&prefix) {
        let rest = &block[start + prefix.len()..];
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    None // malformed block: no valid name found
}

/// Deduplicate resource blocks in merged HCL. Keeps the first occurrence of each
/// `resource "type" "name"` pair. This prevents duplicates when multiple killchain
/// steps share the same CWE and generate identical shared resources (e.g., service plans).
fn dedup_resources(hcl: &str) -> String {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    let mut current_block = String::new();
    let mut brace_depth: i32 = 0;
    let mut in_resource_block = false;
    let mut resource_key: Option<String> = None;

    for line in hcl.lines() {
        let trimmed = line.trim();

        // Detect start of a resource block at top level
        if brace_depth == 0 && trimmed.starts_with("resource ") {
            in_resource_block = true;
            current_block.clear();
            // Extract resource key: `resource "type" "name"` → "type/name"
            resource_key = extract_resource_key(trimmed);
        }

        if in_resource_block {
            current_block.push_str(line);
            current_block.push('\n');
            brace_depth += trimmed.chars().filter(|c| *c == '{').count() as i32;
            brace_depth -= trimmed.chars().filter(|c| *c == '}').count() as i32;

            if brace_depth == 0 {
                // Block complete — check for duplicates
                if let Some(ref key) = resource_key {
                    if seen.insert(key.clone()) {
                        result.push(current_block.clone());
                    }
                    // else: duplicate, skip it
                } else {
                    // Can't parse key, keep it
                    result.push(current_block.clone());
                }
                in_resource_block = false;
                current_block.clear();
                resource_key = None;
            }
        } else {
            result.push(format!("{line}\n"));
        }
    }

    // Flush any remaining partial block
    if !current_block.is_empty() {
        result.push(current_block);
    }

    result.join("")
}

/// Extract a dedup key from a resource declaration line.
/// `resource "azurerm_service_plan" "plan-cwe287" {` → "azurerm_service_plan/plan-cwe287"
fn extract_resource_key(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.split('"').collect();
    if parts.len() >= 4 {
        Some(format!("{}/{}", parts[1], parts[3]))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "merger_tests.rs"]
mod tests;
