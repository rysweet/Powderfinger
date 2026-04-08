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

        let main_tf = format!("{}{}", header, main_sections.join("\n"));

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

    // --- P3-error-paths: Merger edge case tests ---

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
}
