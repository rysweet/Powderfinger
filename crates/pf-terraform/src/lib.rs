//! Terraform HCL template generation for Azure resources.

pub mod generator;

pub use generator::TerraformGenerator;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
