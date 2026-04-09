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
mod tests {
    use super::*;

    #[test]
    fn test_merge_single() {
        let t = TerraformTemplate::new("resource {}");
        let merger = TemplateMerger::new("test");
        let merged = merger.merge(&[&t]).unwrap();
        assert!(merged.main_tf.contains("resource {}"));
        assert!(merged.main_tf.contains("Step 1"));
    }

    #[test]
    fn test_merge_multiple() {
        let t1 = TerraformTemplate::new("resource a {}").with_variables("variable \"a\" {}");
        let t2 = TerraformTemplate::new("resource b {}").with_variables("variable \"b\" {}");
        let merger = TemplateMerger::new("multi");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert!(merged.main_tf.contains("resource a {}"));
        assert!(merged.main_tf.contains("resource b {}"));
        assert!(merged.variables_tf.contains("variable \"a\""));
    }

    #[test]
    fn test_merge_empty_fails() {
        let merger = TemplateMerger::new("empty");
        assert!(merger.merge(&[]).is_err());
    }

    #[test]
    fn test_merge_preserves_tfvars() {
        let t1 = TerraformTemplate::new("a").with_var("location", serde_json::json!("eastus"));
        let t2 = TerraformTemplate::new("b").with_var("env", serde_json::json!("test"));
        let merger = TemplateMerger::new("vars");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert_eq!(merged.tfvars.len(), 2);
    }

    #[test]
    fn test_merge_deduplicates_variables() {
        let t1 = TerraformTemplate::new("a")
            .with_variables("variable \"location\" {\n  type = string\n}");
        let t2 = TerraformTemplate::new("b")
            .with_variables("variable \"location\" {\n  type = string\n}");
        let merger = TemplateMerger::new("dedup");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        let count = merged.variables_tf.matches("variable \"location\"").count();
        assert_eq!(count, 1, "Duplicate variables should be deduplicated");
    }

    #[test]
    fn test_merge_scopes_resource_names() {
        let t1 = TerraformTemplate::new("resource \"azurerm_resource_group\" \"killchain\" {}");
        let t2 = TerraformTemplate::new("resource \"azurerm_resource_group\" \"killchain\" {}");
        let merger = TemplateMerger::new("scope");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert!(merged.main_tf.contains("\"killchain\""));
        assert!(merged.main_tf.contains("\"killchain_s2\""));
    }

    #[test]
    fn test_merge_picks_longest_providers_tf() {
        let t1 = TerraformTemplate::new("a").with_providers("provider azurerm {}");
        let t2 =
            TerraformTemplate::new("b").with_providers("provider azurerm {}\nprovider azuread {}");
        let merger = TemplateMerger::new("providers");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert!(
            merged.providers_tf.contains("azuread"),
            "Merged template should use the most complete providers_tf"
        );
    }

    #[test]
    fn test_merge_providers_tf_not_empty() {
        let t1 = TerraformTemplate::new("a").with_providers("provider azurerm {}");
        let t2 = TerraformTemplate::new("b");
        let merger = TemplateMerger::new("prov");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert!(
            !merged.providers_tf.is_empty(),
            "Merged providers_tf should not discard non-empty providers"
        );
    }

    #[test]
    fn test_merger_debug_clone() {
        let merger = TemplateMerger::new("test");
        let merger2 = merger.clone();
        assert!(format!("{:?}", merger).contains("TemplateMerger"));
        assert!(format!("{:?}", merger2).contains("TemplateMerger"));
    }

    #[test]
    fn test_scope_resource_names_step1_unchanged() {
        let hcl = "\"killchain\" \"vulnerable\" \"plan\"";
        let scoped = scope_resource_names(hcl, 1);
        assert_eq!(scoped, hcl, "Step 1 should not be scoped");
    }

    #[test]
    fn test_scope_resource_names_step2_scoped() {
        let hcl = "resource \"azurerm_rg\" \"killchain\" {\n  name = azurerm_rg.killchain.name\n}";
        let scoped = scope_resource_names(hcl, 2);
        assert!(scoped.contains("\"killchain_s2\""));
        assert!(scoped.contains(".killchain_s2."));
    }

    #[test]
    fn test_extract_block_name_valid() {
        let block = "variable \"location\" {\n  type = string\n}";
        let name = extract_block_name(block, "variable");
        assert_eq!(name, Some("location".to_string()));
    }

    #[test]
    fn test_dedup_variables_removes_duplicates() {
        let t1 = TerraformTemplate::new("a")
            .with_variables("variable \"x\" {\n  type = string\n}\n\nvariable \"y\" {}");
        let t2 = TerraformTemplate::new("b").with_variables("variable \"x\" {\n  type = string\n}");
        let result = dedup_variables(&[&t1, &t2]);
        let count = result.matches("variable \"x\"").count();
        assert_eq!(count, 1);
        assert!(result.contains("variable \"y\""));
    }

    #[test]
    fn test_dedup_resources_removes_duplicates() {
        let hcl = r#"resource "azurerm_service_plan" "plan-cwe287" {
  name = "plan-cwe287"
  location = "eastus"
}

resource "azurerm_service_plan" "plan-cwe287" {
  name = "plan-cwe287"
  location = "eastus"
}

resource "azurerm_web_app" "app1" {
  name = "app1"
}
"#;
        let result = dedup_resources(hcl);
        let count = result.matches("\"plan-cwe287\"").count();
        // Should appear once in the resource block, not twice
        assert_eq!(
            count, 2,
            "Should keep one resource block (type+name = 2 occurrences)"
        );
        assert!(result.contains("\"app1\""));
    }

    #[test]
    fn test_dedup_resources_keeps_different_names() {
        let hcl = r#"resource "azurerm_service_plan" "plan-cwe287" {
  name = "plan1"
}

resource "azurerm_service_plan" "plan-cwe522" {
  name = "plan2"
}
"#;
        let result = dedup_resources(hcl);
        assert!(result.contains("plan-cwe287"));
        assert!(result.contains("plan-cwe522"));
    }

    #[test]
    fn test_extract_resource_key() {
        let line = r#"resource "azurerm_service_plan" "plan-cwe287" {"#;
        let key = extract_resource_key(line);
        assert_eq!(key, Some("azurerm_service_plan/plan-cwe287".to_string()));
    }

    #[test]
    fn test_merge_dedup_shared_cwe_resources() {
        // Simulate two steps sharing the same CWE — both produce plan-cwe287
        let step = r#"resource "azurerm_service_plan" "plan-cwe287" {
  name = "plan-cwe287"
  location = "eastus"
}

resource "azurerm_linux_web_app" "app-cwe287" {
  name = "app-step"
}"#;
        let t1 = TerraformTemplate::new(step);
        let t2 = TerraformTemplate::new(step);
        let merger = TemplateMerger::new("dedup-test");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        let plan_count = merged
            .main_tf
            .matches("resource \"azurerm_service_plan\" \"plan-cwe287\"")
            .count();
        assert_eq!(
            plan_count, 1,
            "Duplicate CWE-specific resources should be deduplicated"
        );
    }
}
