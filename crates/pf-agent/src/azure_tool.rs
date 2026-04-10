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

    #[tracing::instrument(skip(self))]
    async fn list_subscriptions(&self) -> Result<ToolResult, ToolError> {
        let output = run_az_command(
            &["account", "list", "--output", "json"],
            self.config_dir.as_deref(),
        )
        .await?;
        Ok(ToolResult {
            structured: serde_json::from_str(&output).ok(),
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
            structured: serde_json::from_str(&output).ok(),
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
            structured: serde_json::from_str(&output).ok(),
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
            structured: serde_json::from_str(&output).ok(),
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
            structured: serde_json::from_str(&output).ok(),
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
            structured: serde_json::from_str(&output).ok(),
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
        match params.action.as_str() {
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
            "get_nsg_rules" => {
                let nsg = required_arg(params, "nsg_name")?;
                let rg = required_arg(params, "resource_group")?;
                self.get_nsg_rules(nsg, rg).await
            }
            "get_role_assignments" => {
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
        Err(ToolError::ExecutionFailed(format!(
            "az exited with {}: {stderr}",
            result.status
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_run_az_version() {
        let result = run_az_command(&["version", "--output", "json"], None).await;
        match result {
            Ok(output) => {
                assert!(!output.is_empty());
                // `az version` returns a JSON object with "azure-cli" key.
                assert!(output.contains("azure-cli"));
            }
            Err(ToolError::ExecutionFailed(msg)) => {
                // az CLI not installed — acceptable in CI.
                assert!(
                    msg.contains("spawn") || msg.contains("not found") || msg.contains("No such"),
                    "unexpected error: {msg}"
                );
            }
            Err(e) => panic!("unexpected error variant: {e:?}"),
        }
    }

    #[tokio::test]
    async fn test_action_dispatch_list_subscriptions() {
        let tool = AzureTool::new(None);
        let params = ToolParams {
            action: "list_subscriptions".into(),
            args: HashMap::new(),
        };
        // Will fail if az is not installed / not logged in — that's fine.
        let _result = tool.execute(&params).await;
    }

    #[tokio::test]
    async fn test_action_dispatch_unknown() {
        let tool = AzureTool::new(None);
        let params = ToolParams {
            action: "bogus_action".into(),
            args: HashMap::new(),
        };
        let err = tool.execute(&params).await.unwrap_err();
        assert!(matches!(err, ToolError::InvalidParams(_)));
    }

    #[tokio::test]
    async fn test_missing_required_arg() {
        let tool = AzureTool::new(None);
        let params = ToolParams {
            action: "list_resource_groups".into(),
            args: HashMap::new(),
        };
        let err = tool.execute(&params).await.unwrap_err();
        match &err {
            ToolError::InvalidParams(msg) => assert!(msg.contains("subscription_id")),
            other => panic!("expected InvalidParams, got {other:?}"),
        }
    }

    #[test]
    fn test_azure_tool_debug_clone() {
        let tool = AzureTool::new(Some("/custom/config".into()));
        let cloned = tool.clone();
        assert_eq!(format!("{tool:?}"), format!("{cloned:?}"));
        assert_eq!(cloned.config_dir.as_deref(), Some("/custom/config"));
    }

    #[tokio::test]
    async fn test_action_requires_both_args() {
        let tool = AzureTool::new(None);
        // list_resources needs both resource_group and subscription_id
        let mut args = HashMap::new();
        args.insert(
            "resource_group".into(),
            serde_json::Value::String("rg-test".into()),
        );
        let params = ToolParams {
            action: "list_resources".into(),
            args,
        };
        let err = tool.execute(&params).await.unwrap_err();
        match &err {
            ToolError::InvalidParams(msg) => assert!(msg.contains("subscription_id")),
            other => panic!("expected InvalidParams, got {other:?}"),
        }
    }
}
