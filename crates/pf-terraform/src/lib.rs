//! Terraform HCL template generation for Azure resources.

pub mod azure_identity_resources;
pub mod azure_resources;
pub mod azure_resources_ext;
pub mod generator;
pub mod hcl;
pub mod providers;

pub use generator::TerraformGenerator;
pub use hcl::{HclBlock, HclValue};
pub use providers::{providers_tf, providers_tf_with_identity};

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
