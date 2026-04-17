//! Terraform HCL template generation for Azure resources.

pub mod aws_generator;
pub mod aws_resources;
pub mod azure_identity_resources;
pub mod azure_resources;
pub mod azure_resources_ext;
pub mod azure_resources_infra;
pub mod azure_resources_infra2;
pub mod generator;
pub mod hcl;
pub mod providers;
pub mod vuln_apps;
pub mod vuln_apps_ext;
pub mod vuln_apps_ext2;

pub use aws_generator::AwsTerraformGenerator;
pub use generator::TerraformGenerator;
pub use hcl::{HclBlock, HclValue};
pub use providers::{providers_tf, providers_tf_with_identity};

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_modules_accessible() {
        // Verify key re-exports are accessible
        let _gen = crate::TerraformGenerator::new();
        let block = crate::HclBlock::resource("azurerm_resource_group", "test");
        assert!(!crate::hcl::render_blocks(&[block]).is_empty());
    }
}
