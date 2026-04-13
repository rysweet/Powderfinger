use crate::deployer::DeployError;
use std::path::Path;
use std::process::Command;

/// Wrapper around the Terraform CLI
#[derive(Debug, Clone)]
pub struct TerraformCli {
    binary: String,
}

impl TerraformCli {
    pub fn new() -> Self {
        Self {
            binary: "terraform".to_string(),
        }
    }

    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Check if terraform is available
    pub fn is_available(&self) -> bool {
        Command::new(&self.binary).arg("version").output().is_ok()
    }

    /// Run terraform init
    pub fn init(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(work_dir, &["init", "-no-color", "-input=false"])
            .map_err(|e| DeployError::InitFailed(e.to_string()))
    }

    /// Run terraform plan
    pub fn plan(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(work_dir, &["plan", "-no-color", "-input=false"])
            .map_err(|e| DeployError::PlanFailed(e.to_string()))
    }

    /// Run terraform apply with auto-approve
    pub fn apply(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(
            work_dir,
            &["apply", "-no-color", "-input=false", "-auto-approve"],
        )
        .map_err(|e| DeployError::ApplyFailed(e.to_string()))
    }

    /// Run terraform destroy with auto-approve
    pub fn destroy(&self, work_dir: &Path) -> Result<(), DeployError> {
        self.run_command(
            work_dir,
            &["destroy", "-no-color", "-input=false", "-auto-approve"],
        )
        .map_err(|e| DeployError::ApplyFailed(e.to_string()))?;
        Ok(())
    }

    /// Run terraform validate
    pub fn validate(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(work_dir, &["validate", "-no-color"])
            .map_err(|e| DeployError::PlanFailed(e.to_string()))
    }

    /// Run terraform output -json and parse key/value pairs
    pub fn output(
        &self,
        work_dir: &Path,
    ) -> Result<std::collections::HashMap<String, String>, DeployError> {
        let result = Command::new(&self.binary)
            .current_dir(work_dir)
            .args(["output", "-json", "-no-color"])
            .output()
            .map_err(DeployError::Io)?;
        if !result.status.success() {
            return Ok(std::collections::HashMap::new());
        }
        let stdout = String::from_utf8_lossy(&result.stdout);
        let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            eprintln!("warn: failed to parse terraform output JSON: {e}");
            serde_json::Value::default()
        });
        let mut map = std::collections::HashMap::new();
        if let Some(obj) = parsed.as_object() {
            for (k, v) in obj {
                if let Some(val) = v.get("value") {
                    let s = match val.as_str() {
                        Some(s) => s.to_string(),
                        None => val.to_string(),
                    };
                    map.insert(k.clone(), s);
                }
            }
        }
        Ok(map)
    }

    fn run_command(&self, work_dir: &Path, args: &[&str]) -> Result<String, std::io::Error> {
        let output = Command::new(&self.binary)
            .current_dir(work_dir)
            .args(args)
            .output()?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            Err(std::io::Error::other(stderr))
        }
    }
}

impl Default for TerraformCli {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_creation() {
        let cli = TerraformCli::new();
        assert_eq!(cli.binary, "terraform");
    }

    #[test]
    fn test_custom_binary() {
        let cli = TerraformCli::with_binary("/usr/local/bin/terraform");
        assert_eq!(cli.binary, "/usr/local/bin/terraform");
    }

    #[test]
    fn test_output_with_missing_binary() {
        let cli = TerraformCli::with_binary("nonexistent-terraform-binary");
        let dir = std::path::PathBuf::from(".");
        let result = cli.output(&dir);
        // Should return Io error since binary doesn't exist
        assert!(result.is_err());
    }
}
