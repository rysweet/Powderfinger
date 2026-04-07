use pf_types::killchain::Killchain;
use pf_types::terraform::TerraformTemplate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::terraform_cli::TerraformCli;

#[derive(Error, Debug)]
pub enum DeployError {
    #[error("Terraform not found. Install terraform CLI.")]
    TerraformNotFound,
    #[error("Terraform init failed: {0}")]
    InitFailed(String),
    #[error("Terraform plan failed: {0}")]
    PlanFailed(String),
    #[error("Terraform apply failed: {0}")]
    ApplyFailed(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Template has no content")]
    EmptyTemplate,
}

/// Result of a deployment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResult {
    pub deployment_id: String,
    pub resource_group: String,
    pub status: DeployStatus,
    pub outputs: std::collections::HashMap<String, String>,
    pub resources_created: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DeployStatus {
    Planned,
    Applied,
    Failed(String),
    Destroyed,
}

/// Deploys terraform templates to Azure
pub struct Deployer {
    cli: TerraformCli,
    work_dir: std::path::PathBuf,
}

impl Deployer {
    pub fn new(work_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            cli: TerraformCli::new(),
            work_dir: work_dir.into(),
        }
    }

    /// Write template files to the working directory
    pub fn write_template(&self, template: &TerraformTemplate) -> Result<(), DeployError> {
        if template.main_tf.is_empty() {
            return Err(DeployError::EmptyTemplate);
        }
        std::fs::create_dir_all(&self.work_dir)?;
        std::fs::write(self.work_dir.join("main.tf"), &template.main_tf)?;
        if !template.variables_tf.is_empty() {
            std::fs::write(self.work_dir.join("variables.tf"), &template.variables_tf)?;
        }
        if !template.outputs_tf.is_empty() {
            std::fs::write(self.work_dir.join("outputs.tf"), &template.outputs_tf)?;
        }
        Ok(())
    }

    /// Plan the deployment (dry run)
    pub fn plan(&self, template: &TerraformTemplate) -> Result<DeployResult, DeployError> {
        self.write_template(template)?;
        self.cli.init(&self.work_dir)?;
        self.cli.plan(&self.work_dir)?;
        Ok(DeployResult {
            deployment_id: uuid::Uuid::new_v4().to_string(),
            resource_group: String::new(),
            status: DeployStatus::Planned,
            outputs: std::collections::HashMap::new(),
            resources_created: Vec::new(),
        })
    }

    /// Apply the deployment
    pub fn apply(&self, template: &TerraformTemplate) -> Result<DeployResult, DeployError> {
        self.write_template(template)?;
        self.cli.init(&self.work_dir)?;
        self.cli.apply(&self.work_dir)?;
        Ok(DeployResult {
            deployment_id: uuid::Uuid::new_v4().to_string(),
            resource_group: String::new(),
            status: DeployStatus::Applied,
            outputs: std::collections::HashMap::new(),
            resources_created: Vec::new(),
        })
    }

    /// Destroy deployed resources
    pub fn destroy(&self) -> Result<(), DeployError> {
        self.cli.destroy(&self.work_dir)
    }

    /// Deploy a full killchain (compose + apply)
    pub fn deploy_killchain(
        &self,
        _killchain: &Killchain,
        combined_template: &TerraformTemplate,
    ) -> Result<DeployResult, DeployError> {
        self.apply(combined_template)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_template() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let template = TerraformTemplate::new("resource {}").with_variables("variable \"x\" {}");
        deployer.write_template(&template).unwrap();
        assert!(dir.path().join("main.tf").exists());
        assert!(dir.path().join("variables.tf").exists());
    }

    #[test]
    fn test_empty_template_fails() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let template = TerraformTemplate::new("");
        assert!(deployer.write_template(&template).is_err());
    }

    #[test]
    fn test_deploy_status_serialization() {
        let s = DeployStatus::Applied;
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"applied\"");
    }
}
