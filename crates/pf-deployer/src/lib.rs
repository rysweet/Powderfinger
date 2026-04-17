//! Azure deployment via Terraform CLI wrapper.

mod cost_estimator;
mod deployer;
pub mod pricing;
mod terraform_cli;

pub use cost_estimator::{
    COST_BUFFER, CostError, CostEstimate, CostLine, estimate_for_dir, estimate_from_hcl,
    estimate_from_plan_json,
};
pub use deployer::{
    DeployError, DeployManifest, DeployResult, DeployStatus, DeployStepManifest, Deployer,
};
pub use pricing::{DEFAULT_PRICE, ResourcePrice, pricing_table};
pub use terraform_cli::TerraformCli;
