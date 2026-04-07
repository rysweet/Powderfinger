use pf_types::terraform::TerraformTemplate;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum MergeError {
    #[error("No templates to merge")]
    Empty,
}

/// Merges multiple TerraformTemplates into a single combined template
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

        // Merge main.tf sections with step separators
        let main_sections: Vec<String> = templates
            .iter()
            .enumerate()
            .map(|(i, t)| format!("# === Step {} ===\n{}\n", i + 1, t.main_tf))
            .collect();

        let main_tf = format!("{}{}", header, main_sections.join("\n"));

        // Merge variables.tf
        let var_sections: Vec<&str> = templates
            .iter()
            .map(|t| t.variables_tf.as_str())
            .filter(|v| !v.is_empty())
            .collect();
        let variables_tf = var_sections.join("\n\n");

        // Merge outputs.tf
        let out_sections: Vec<&str> = templates
            .iter()
            .map(|t| t.outputs_tf.as_str())
            .filter(|o| !o.is_empty())
            .collect();
        let outputs_tf = out_sections.join("\n\n");

        // Merge tfvars
        let mut combined_vars = std::collections::HashMap::new();
        for t in templates {
            for (k, v) in &t.tfvars {
                combined_vars.insert(k.clone(), v.clone());
            }
        }

        Ok(TerraformTemplate {
            main_tf,
            variables_tf,
            outputs_tf,
            tfvars: combined_vars,
            provider_version: "~> 4.0".to_string(),
        })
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
        let t1 = TerraformTemplate::new("resource a {}").with_variables("variable a {}");
        let t2 = TerraformTemplate::new("resource b {}").with_variables("variable b {}");
        let merger = TemplateMerger::new("multi");
        let merged = merger.merge(&[&t1, &t2]).unwrap();
        assert!(merged.main_tf.contains("resource a {}"));
        assert!(merged.main_tf.contains("resource b {}"));
        assert!(merged.variables_tf.contains("variable a {}"));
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
}
