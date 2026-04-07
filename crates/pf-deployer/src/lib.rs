//! Azure deployment via Terraform CLI wrapper.

mod deployer;
mod terraform_cli;

pub use deployer::{
    DeployError, DeployManifest, DeployResult, DeployStatus, DeployStepManifest, Deployer,
};
pub use terraform_cli::TerraformCli;
