use pf_types::killchain::Killchain;
use pf_types::terraform::TerraformTemplate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::terraform_cli::TerraformCli;

#[derive(Error, Debug)]
pub enum DeployError {
    /// Terraform CLI not found — reserved for future pre-flight checks
    #[allow(dead_code)]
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
    DryRun,
}

/// Deployment manifest for tracking what was deployed
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployManifest {
    pub killchain_name: String,
    pub steps: Vec<DeployStepManifest>,
    pub total_resources: usize,
    pub work_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployStepManifest {
    pub step_index: usize,
    pub cwe_id: String,
    pub resource_count: usize,
}

/// Deploys terraform templates to Azure
#[derive(Debug, Clone)]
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
        if !template.providers_tf.is_empty() {
            std::fs::write(self.work_dir.join("providers.tf"), &template.providers_tf)?;
        }
        Ok(())
    }

    /// Dry-run: write template files and validate structure without terraform CLI.
    pub fn dry_run(&self, template: &TerraformTemplate) -> Result<DeployResult, DeployError> {
        self.write_template(template)?;
        let resources = count_resources(&template.main_tf);
        Ok(DeployResult {
            deployment_id: uuid::Uuid::new_v4().to_string(),
            resource_group: extract_rg(&template.main_tf),
            status: DeployStatus::DryRun,
            outputs: std::collections::HashMap::new(),
            resources_created: resources,
        })
    }

    /// Plan the deployment (terraform plan)
    pub fn plan(&self, template: &TerraformTemplate) -> Result<DeployResult, DeployError> {
        self.write_template(template)?;
        self.cli.init(&self.work_dir)?;
        self.cli.plan(&self.work_dir)?;
        let resources = count_resources(&template.main_tf);
        Ok(DeployResult {
            deployment_id: uuid::Uuid::new_v4().to_string(),
            resource_group: extract_rg(&template.main_tf),
            status: DeployStatus::Planned,
            outputs: std::collections::HashMap::new(),
            resources_created: resources,
        })
    }

    /// Apply the deployment
    pub fn apply(&self, template: &TerraformTemplate) -> Result<DeployResult, DeployError> {
        self.write_template(template)?;
        self.cli.init(&self.work_dir)?;
        self.cli.apply(&self.work_dir)?;
        let resources = count_resources(&template.main_tf);
        let outputs = self.cli.output(&self.work_dir).unwrap_or_else(|e| {
            tracing::warn!("terraform output failed after apply: {e}");
            std::collections::HashMap::new()
        });
        Ok(DeployResult {
            deployment_id: uuid::Uuid::new_v4().to_string(),
            resource_group: extract_rg(&template.main_tf),
            status: DeployStatus::Applied,
            outputs,
            resources_created: resources,
        })
    }

    /// Destroy deployed resources
    pub fn destroy(&self) -> Result<(), DeployError> {
        self.cli.destroy(&self.work_dir)
    }

    /// Deploy a full killchain: writes manifest + applies
    #[tracing::instrument(skip_all, fields(chain_id = %killchain.id))]
    pub fn deploy_killchain(
        &self,
        killchain: &Killchain,
        combined_template: &TerraformTemplate,
    ) -> Result<DeployResult, DeployError> {
        tracing::info!("Deploying killchain");
        let manifest = self.build_manifest(killchain, combined_template);
        let manifest_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| DeployError::ApplyFailed(e.to_string()))?;
        std::fs::create_dir_all(&self.work_dir)?;
        std::fs::write(self.work_dir.join("manifest.json"), manifest_json)?;
        self.apply(combined_template)
    }

    /// Build a deployment manifest from a killchain
    #[tracing::instrument(skip_all, fields(chain_id = %killchain.id))]
    pub fn build_manifest(
        &self,
        killchain: &Killchain,
        template: &TerraformTemplate,
    ) -> DeployManifest {
        tracing::info!("Building deployment manifest");
        let steps: Vec<DeployStepManifest> = killchain
            .steps
            .iter()
            .enumerate()
            .map(|(i, step)| {
                let cwe_id = step
                    .weakness
                    .cwe_id
                    .as_deref()
                    .unwrap_or("unknown")
                    .to_string();
                let resource_count = step
                    .weakness
                    .resource_plan
                    .as_ref()
                    .map_or(0, |p| p.resources.len());
                DeployStepManifest {
                    step_index: i + 1,
                    cwe_id,
                    resource_count,
                }
            })
            .collect();
        let total_resources = count_resources(&template.main_tf).len();
        DeployManifest {
            killchain_name: killchain.name.clone(),
            steps,
            total_resources,
            work_dir: self.work_dir.display().to_string(),
        }
    }
}

/// Extract resource names from HCL
fn count_resources(hcl: &str) -> Vec<String> {
    hcl.lines()
        .filter(|line| line.trim_start().starts_with("resource \""))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('"').collect();
            if parts.len() >= 4 {
                Some(format!("{}.{}", parts[1], parts[3]))
            } else {
                None
            }
        })
        .collect()
}

/// Extract resource group name from HCL
fn extract_rg(hcl: &str) -> String {
    for line in hcl.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("name = \"rg-") {
            return trimmed.split('"').nth(1).unwrap_or("unknown").to_string();
        }
    }
    String::new()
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
    fn test_write_template_with_providers() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let template =
            TerraformTemplate::new("resource {}").with_providers("provider \"azurerm\" {}");
        deployer.write_template(&template).unwrap();
        assert!(dir.path().join("main.tf").exists());
        assert!(dir.path().join("providers.tf").exists());
        let content = std::fs::read_to_string(dir.path().join("providers.tf")).unwrap();
        assert!(content.contains("azurerm"));
    }

    #[test]
    fn test_write_template_no_providers_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let template = TerraformTemplate::new("resource {}");
        deployer.write_template(&template).unwrap();
        assert!(!dir.path().join("providers.tf").exists());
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

    #[test]
    fn test_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let tf = r#"resource "azurerm_resource_group" "killchain" {
  name = "rg-test"
}
resource "azurerm_key_vault" "vulnerable" {
  name = "kv-test"
}"#;
        let template = TerraformTemplate::new(tf);
        let result = deployer.dry_run(&template).unwrap();
        assert_eq!(result.status, DeployStatus::DryRun);
        assert_eq!(result.resources_created.len(), 2);
        assert_eq!(result.resource_group, "rg-test");
        assert!(dir.path().join("main.tf").exists());
    }

    #[test]
    fn test_count_resources() {
        let hcl = r#"resource "azurerm_resource_group" "rg" {}
resource "azurerm_key_vault" "kv" {}
data "azurerm_client_config" "current" {}"#;
        let res = count_resources(hcl);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0], "azurerm_resource_group.rg");
    }

    #[test]
    fn test_extract_rg() {
        let hcl = "resource \"azurerm_resource_group\" \"killchain\" {\n  name = \"rg-chain\"\n}";
        assert_eq!(extract_rg(hcl), "rg-chain");
    }

    #[test]
    fn test_manifest_serialization() {
        let manifest = DeployManifest {
            killchain_name: "test".to_string(),
            steps: vec![DeployStepManifest {
                step_index: 1,
                cwe_id: "CWE-532".to_string(),
                resource_count: 4,
            }],
            total_resources: 4,
            work_dir: "/var/deploy/test".to_string(),
        };
        let json = serde_json::to_string_pretty(&manifest).unwrap();
        assert!(json.contains("CWE-532"));
        let parsed: DeployManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.steps.len(), 1);
    }

    // --- P3-error-paths: Error handling tests ---

    #[test]
    fn test_deployer_debug_clone() {
        let dir = tempfile::tempdir().unwrap();
        let deployer = Deployer::new(dir.path());
        let deployer2 = deployer.clone();
        assert!(format!("{:?}", deployer).contains("Deployer"));
        assert!(format!("{:?}", deployer2).contains("Deployer"));
    }

    #[test]
    fn test_deploy_status_all_variants() {
        for status in [
            DeployStatus::Planned,
            DeployStatus::Applied,
            DeployStatus::Failed("err".into()),
            DeployStatus::Destroyed,
            DeployStatus::DryRun,
        ] {
            let json = serde_json::to_string(&status).unwrap();
            let parsed: DeployStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, status);
        }
    }

    #[test]
    fn test_count_resources_empty() {
        let res = count_resources("");
        assert!(res.is_empty());
    }

    #[test]
    fn test_extract_rg_missing() {
        assert!(extract_rg("no resource group here").is_empty());
    }
}
