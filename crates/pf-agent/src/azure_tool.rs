//! Azure CLI wrapper tool for investigation agents.
//!
//! Provides resource enumeration and inspection via the `az` CLI,
//! enabling agents to discover tenant resources during investigation.

use crate::tools::{AgentTool, ToolError, ToolParams, ToolResult};
use async_trait::async_trait;
use std::time::Duration;
use tokio::process::Command;

/// Timeout for all `az` CLI invocations.
const AZ_TIMEOUT: Duration = Duration::from_secs(30);

/// Azure CLI wrapper tool for resource enumeration and inspection.
#[derive(Debug, Clone)]
pub struct AzureTool {
    /// Optional override for `AZURE_CONFIG_DIR`.
    pub config_dir: Option<String>,
}

impl AzureTool {
    pub fn new(config_dir: Option<String>) -> Self {
        Self { config_dir }
    }

    fn parse_structured(output: &str) -> Option<serde_json::Value> {
        match serde_json::from_str(output) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::debug!(error = %e, "az CLI output is not valid JSON");
                None
            }
        }
    }

    #[tracing::instrument(skip(self))]
    async fn list_subscriptions(&self) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &["account", "list", "--output", "json"],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn list_resource_groups(&self, subscription_id: &str) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &[
                "group",
                "list",
                "--subscription",
                subscription_id,
                "--output",
                "json",
            ],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn list_resources(
        &self,
        resource_group: &str,
        subscription_id: &str,
    ) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &[
                "resource",
                "list",
                "--resource-group",
                resource_group,
                "--subscription",
                subscription_id,
                "--output",
                "json",
            ],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn show_resource(&self, resource_id: &str) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &["resource", "show", "--ids", resource_id, "--output", "json"],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn get_nsg_rules(
        &self,
        nsg_name: &str,
        resource_group: &str,
    ) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &[
                "network",
                "nsg",
                "rule",
                "list",
                "--nsg-name",
                nsg_name,
                "--resource-group",
                resource_group,
                "--output",
                "json",
            ],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }

    #[tracing::instrument(skip(self))]
    async fn get_role_assignments(&self, subscription_id: &str) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &[
                "role",
                "assignment",
                "list",
                "--subscription",
                subscription_id,
                "--all",
                "--output",
                "json",
            ],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: Self::parse_structured(&output),
            output,
            success: true,
        })
    }
}

/// Extract a required string argument from `ToolParams`.
fn required_arg<'a>(params: &'a ToolParams, key: &str) -> Result<&'a str, ToolError> {
    params
        .args
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| ToolError::InvalidParams(format!("{key} is required")))
}

#[async_trait]
impl AgentTool for AzureTool {
    fn name(&self) -> &str {
        "azure"
    }

    fn description(&self) -> &str {
        "Query Azure resources via az CLI"
    }

    #[tracing::instrument(skip(self))]
    async fn execute(&self, params: &ToolParams) -> Result<ToolResult, ToolError> {
        // Normalize: LLMs often send hyphens (list-resources) instead of underscores
        let action = params.action.replace('-', "_");
        match action.as_str() {
            "list_subscriptions" => self.list_subscriptions().await,
            "list_resource_groups" => {
                let sub = required_arg(params, "subscription_id")?;
                self.list_resource_groups(sub).await
            }
            "list_resources" => {
                let rg = required_arg(params, "resource_group")?;
                let sub = required_arg(params, "subscription_id")?;
                self.list_resources(rg, sub).await
            }
            "show_resource" => {
                let id = required_arg(params, "resource_id")?;
                self.show_resource(id).await
            }
            "get_nsg_rules" | "list_nsgs" => {
                let nsg = required_arg(params, "nsg_name")?;
                let rg = required_arg(params, "resource_group")?;
                self.get_nsg_rules(nsg, rg).await
            }
            "get_role_assignments" | "list_role_assignments" => {
                let sub = required_arg(params, "subscription_id")?;
                self.get_role_assignments(sub).await
            }
            other => Err(ToolError::InvalidParams(format!("Unknown action: {other}"))),
        }
    }
}

/// Spawn an `az` CLI command with optional config-dir override and a 30-second timeout.
#[tracing::instrument]
pub async fn run_az_command(args: &[&str], config_dir: Option<&str>) -> Result<String, ToolError> {
    let mut cmd = Command::new("az");
    cmd.args(args);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }

    let result = tokio::time::timeout(AZ_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            ToolError::ExecutionFailed(format!("az command timed out after {AZ_TIMEOUT:?}"))
        })?
        .map_err(|e| ToolError::ExecutionFailed(format!("Failed to spawn az: {e}")))?;

    if result.status.success() {
        String::from_utf8(result.stdout)
            .map_err(|e| ToolError::ExecutionFailed(format!("Invalid UTF-8 in stdout: {e}")))
    } else {
        let stderr = String::from_utf8_lossy(&result.stderr);
        // Truncate stderr to avoid leaking verbose Azure error details
        let sanitized: String = stderr.chars().take(200).collect();
        Err(ToolError::ExecutionFailed(format!(
            "az exited with {}: {sanitized}",
            result.status
        )))
    }
}

#[cfg(test)]
#[path = "azure_tool_tests.rs"]
mod tests;
