use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A generated Terraform template
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TerraformTemplate {
    pub main_tf: String,
    pub variables_tf: String,
    pub outputs_tf: String,
    pub providers_tf: String,
    pub tfvars: HashMap<String, serde_json::Value>,
    pub provider_version: String,
}

impl TerraformTemplate {
    pub fn new(main_tf: impl Into<String>) -> Self {
        Self {
            main_tf: main_tf.into(),
            variables_tf: String::new(),
            outputs_tf: String::new(),
            providers_tf: String::new(),
            tfvars: HashMap::new(),
            provider_version: "~> 4.0".into(),
        }
    }

    pub fn with_variables(mut self, variables_tf: impl Into<String>) -> Self {
        self.variables_tf = variables_tf.into();
        self
    }

    pub fn with_outputs(mut self, outputs_tf: impl Into<String>) -> Self {
        self.outputs_tf = outputs_tf.into();
        self
    }

    pub fn with_providers(mut self, providers_tf: impl Into<String>) -> Self {
        self.providers_tf = providers_tf.into();
        self
    }

    pub fn with_var(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.tfvars.insert(key.into(), value);
        self
    }

    /// Concatenates all template fields into a single string for hashing
    pub fn content_hash_input(&self) -> String {
        let mut tvars: Vec<(&String, &serde_json::Value)> = self.tfvars.iter().collect();
        tvars.sort_by_key(|(k, _)| *k);
        let tvars_str: String = tvars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{}\n---\n{}\n---\n{}\n---\n{}\n---\n{}\n---\n{}",
            self.main_tf,
            self.variables_tf,
            self.outputs_tf,
            self.providers_tf,
            self.provider_version,
            tvars_str
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_terraform_template_builder() {
        let t = TerraformTemplate::new("resource \"azurerm_resource_group\" \"rg\" {}")
            .with_variables("variable \"location\" {}")
            .with_outputs("output \"rg_id\" {}")
            .with_var("location", serde_json::json!("eastus"));

        assert!(t.main_tf.contains("azurerm_resource_group"));
        assert!(t.variables_tf.contains("location"));
        assert_eq!(t.tfvars.get("location"), Some(&serde_json::json!("eastus")));
    }

    #[test]
    fn test_template_serialization() {
        let t = TerraformTemplate::new("test");
        let json = serde_json::to_string(&t).unwrap();
        let parsed: TerraformTemplate = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.main_tf, t.main_tf);
    }

    #[test]
    fn test_content_hash_input() {
        let t = TerraformTemplate::new("main")
            .with_variables("vars")
            .with_outputs("outs");
        let hash_input = t.content_hash_input();
        assert!(hash_input.contains("main"));
        assert!(hash_input.contains("vars"));
        assert!(hash_input.contains("outs"));
        assert!(hash_input.contains("~> 4.0"));
    }

    #[test]
    fn test_content_hash_includes_tfvars_and_version() {
        let t1 = TerraformTemplate::new("main")
            .with_variables("vars")
            .with_outputs("outs")
            .with_var("location", serde_json::json!("eastus"));
        let t2 = TerraformTemplate::new("main")
            .with_variables("vars")
            .with_outputs("outs")
            .with_var("location", serde_json::json!("westus"));
        assert_ne!(
            t1.content_hash_input(),
            t2.content_hash_input(),
            "Different tfvars should produce different hash inputs"
        );
        let mut t3 = TerraformTemplate::new("main")
            .with_variables("vars")
            .with_outputs("outs");
        t3.provider_version = "~> 3.0".into();
        let t4 = TerraformTemplate::new("main")
            .with_variables("vars")
            .with_outputs("outs");
        assert_ne!(
            t3.content_hash_input(),
            t4.content_hash_input(),
            "Different provider versions should produce different hash inputs"
        );
    }

    #[test]
    fn test_content_hash_includes_providers_tf() {
        let t1 = TerraformTemplate::new("main").with_providers("provider A");
        let t2 = TerraformTemplate::new("main").with_providers("provider B");
        assert_ne!(
            t1.content_hash_input(),
            t2.content_hash_input(),
            "Different providers_tf should produce different hash inputs"
        );
        assert!(t1.content_hash_input().contains("provider A"));
    }

    #[test]
    fn test_with_providers_builder() {
        let t = TerraformTemplate::new("main").with_providers("provider {}");
        assert_eq!(t.providers_tf, "provider {}");
    }
}
