use crate::deployer::DeployError;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use wait_timeout::ChildExt;

/// Default timeout for terraform commands (init may download providers).
const TF_INIT_TIMEOUT: Duration = Duration::from_secs(180);
/// Timeout for plan/apply/destroy operations.
const TF_OP_TIMEOUT: Duration = Duration::from_secs(300);
/// Short timeout for version checks.
const TF_VERSION_TIMEOUT: Duration = Duration::from_secs(15);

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
        let mut cmd = Command::new(&self.binary);
        cmd.arg("version");
        output_with_timeout(cmd, TF_VERSION_TIMEOUT).is_ok()
    }

    /// Run terraform init
    pub fn init(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(
            work_dir,
            &["init", "-no-color", "-input=false"],
            TF_INIT_TIMEOUT,
        )
        .map_err(|e| DeployError::InitFailed(e.to_string()))
    }

    /// Run terraform plan
    pub fn plan(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(
            work_dir,
            &["plan", "-no-color", "-input=false"],
            TF_OP_TIMEOUT,
        )
        .map_err(|e| DeployError::PlanFailed(e.to_string()))
    }

    /// Run terraform apply with auto-approve
    pub fn apply(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(
            work_dir,
            &["apply", "-no-color", "-input=false", "-auto-approve"],
            TF_OP_TIMEOUT,
        )
        .map_err(|e| DeployError::ApplyFailed(e.to_string()))
    }

    /// Run terraform destroy with auto-approve
    pub fn destroy(&self, work_dir: &Path) -> Result<(), DeployError> {
        self.run_command(
            work_dir,
            &["destroy", "-no-color", "-input=false", "-auto-approve"],
            TF_OP_TIMEOUT,
        )
        .map_err(|e| DeployError::ApplyFailed(e.to_string()))?;
        Ok(())
    }

    /// Run terraform validate
    pub fn validate(&self, work_dir: &Path) -> Result<String, DeployError> {
        self.run_command(work_dir, &["validate", "-no-color"], TF_OP_TIMEOUT)
            .map_err(|e| DeployError::PlanFailed(e.to_string()))
    }

    /// Run terraform output -json and parse key/value pairs
    pub fn output(
        &self,
        work_dir: &Path,
    ) -> Result<std::collections::HashMap<String, String>, DeployError> {
        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(work_dir)
            .args(["output", "-json", "-no-color"]);
        let result = output_with_timeout(cmd, TF_OP_TIMEOUT).map_err(DeployError::Io)?;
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

    fn run_command(
        &self,
        work_dir: &Path,
        args: &[&str],
        timeout: Duration,
    ) -> Result<String, std::io::Error> {
        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(work_dir).args(args);
        let output = output_with_timeout(cmd, timeout)?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            Err(std::io::Error::other(stderr))
        }
    }
}

/// Run a command with a wall-clock timeout. Returns `ErrorKind::TimedOut` on
/// timeout; the child is killed before returning.
fn output_with_timeout(mut cmd: Command, timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let status = match child.wait_timeout(timeout) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("terraform timed out after {timeout:?}"),
            ));
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(e);
        }
    };

    let stdout = stdout_handle.join().unwrap_or_else(|e| {
        tracing::warn!("stdout reader thread panicked: {e:?}");
        Vec::new()
    });
    let stderr = stderr_handle.join().unwrap_or_else(|e| {
        tracing::warn!("stderr reader thread panicked: {e:?}");
        Vec::new()
    });
    Ok(Output {
        status,
        stdout,
        stderr,
    })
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
