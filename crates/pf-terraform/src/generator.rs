use pf_types::resource::ResourcePlan;
use pf_types::terraform::TerraformTemplate;

/// Generates Terraform HCL from resource plans
pub struct TerraformGenerator;

impl TerraformGenerator {
    pub fn new() -> Self {
        Self
    }

    pub fn generate(&self, plan: &ResourcePlan) -> TerraformTemplate {
        let mut main_tf = String::new();
        main_tf.push_str("terraform {\n  required_providers {\n    azurerm = {\n      source  = \"hashicorp/azurerm\"\n      version = \"~> 4.0\"\n    }\n  }\n}\n\nprovider \"azurerm\" {\n  features {}\n}\n\n");

        for resource in &plan.resources {
            main_tf.push_str(&format!(
                "# Resource: {} ({})\n",
                resource.name, resource.resource_type
            ));
            main_tf.push_str(&format!(
                "# TODO: Generate HCL for {:?}\n\n",
                resource.resource_type
            ));
        }

        TerraformTemplate::new(main_tf)
    }
}

impl Default for TerraformGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::resource::{AzureResourceType, Resource, ResourcePlan};
    use std::collections::HashMap;

    #[test]
    fn test_generate_basic_template() {
        let mut plan = ResourcePlan::new("CWE-532");
        plan.add_resource(Resource {
            resource_type: AzureResourceType::ResourceGroup,
            name: "rg-test".into(),
            configuration: HashMap::new(),
            intentional_misconfigs: vec![],
            depends_on: vec![],
        });

        let generator = TerraformGenerator::new();
        let template = generator.generate(&plan);
        assert!(template.main_tf.contains("azurerm"));
        assert!(template.main_tf.contains("rg-test"));
    }
}
