//! Agent tool registry — tools available to investigation agents.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A tool that agents can invoke during investigation.
#[async_trait]
pub trait AgentTool: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    async fn execute(&self, params: &ToolParams) -> Result<ToolResult, ToolError>;
}

/// Parameters passed to a tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolParams {
    pub action: String,
    pub args: HashMap<String, serde_json::Value>,
}

/// Result from a tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub output: String,
    pub structured: Option<serde_json::Value>,
    pub success: bool,
}

/// Tool execution errors.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("Tool not found: {0}")]
    NotFound(String),
    #[error("Execution failed: {0}")]
    ExecutionFailed(String),
    #[error("Invalid parameters: {0}")]
    InvalidParams(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
}

/// Registry of available tools for agents.
#[derive(Debug, Default)]
pub struct ToolRegistry {
    tools: HashMap<String, Box<dyn AgentTool>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: Box<dyn AgentTool>) {
        self.tools.insert(tool.name().to_string(), tool);
    }

    pub fn get(&self, name: &str) -> Option<&dyn AgentTool> {
        self.tools.get(name).map(|t| t.as_ref())
    }

    pub fn list(&self) -> Vec<&str> {
        self.tools.keys().map(|k| k.as_str()).collect()
    }

    pub async fn execute(
        &self,
        tool_name: &str,
        params: &ToolParams,
    ) -> Result<ToolResult, ToolError> {
        let tool = self
            .tools
            .get(tool_name)
            .ok_or_else(|| ToolError::NotFound(tool_name.into()))?;
        tool.execute(params).await
    }
}

/// CWE lookup tool — queries pf-cwe knowledge graph.
#[derive(Debug)]
pub struct CweLookupTool;

#[async_trait]
impl AgentTool for CweLookupTool {
    fn name(&self) -> &str {
        "cwe-lookup"
    }
    fn description(&self) -> &str {
        "Query the CWE knowledge graph for weakness details"
    }

    async fn execute(&self, params: &ToolParams) -> Result<ToolResult, ToolError> {
        let cwe_id = params
            .args
            .get("cwe_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::InvalidParams("cwe_id required".into()))?;

        let result = pf_cwe::embedded_catalog().get(cwe_id);
        match result {
            Some(entry) => {
                let structured = serde_json::to_value(entry).map_err(|e| {
                    ToolError::ExecutionFailed(format!("CWE serialization failed: {e}"))
                })?;
                Ok(ToolResult {
                    output: format!("{}: {}", entry.id, entry.name),
                    structured: Some(structured),
                    success: true,
                })
            }
            None => Ok(ToolResult {
                output: format!("CWE {cwe_id} not found"),
                structured: None,
                success: false,
            }),
        }
    }
}

/// Terraform analysis tool — inspects generated HCL.
#[derive(Debug)]
pub struct TerraformTool;

#[async_trait]
impl AgentTool for TerraformTool {
    fn name(&self) -> &str {
        "terraform"
    }
    fn description(&self) -> &str {
        "Analyze or generate Terraform HCL configurations"
    }

    async fn execute(&self, params: &ToolParams) -> Result<ToolResult, ToolError> {
        match params.action.as_str() {
            "list-resources" => {
                let dir = params
                    .args
                    .get("dir")
                    .and_then(|v| v.as_str())
                    .unwrap_or("./deploy");
                let path = std::path::Path::new(dir);
                if !path.exists() {
                    return Ok(ToolResult {
                        output: format!("Directory not found: {dir}"),
                        structured: None,
                        success: false,
                    });
                }
                let mut resources = Vec::new();
                if let Ok(entries) = std::fs::read_dir(path) {
                    for entry in entries.flatten() {
                        if entry.path().extension().is_some_and(|e| e == "tf") {
                            resources.push(entry.path().display().to_string());
                        }
                    }
                }
                let structured = serde_json::to_value(&resources).map_err(|e| {
                    ToolError::ExecutionFailed(format!("resource list serialization failed: {e}"))
                })?;
                Ok(ToolResult {
                    output: format!("Found {} .tf files", resources.len()),
                    structured: Some(structured),
                    success: true,
                })
            }
            _ => Err(ToolError::InvalidParams(format!(
                "Unknown action: {}",
                params.action
            ))),
        }
    }
}

/// Build a default tool registry with all built-in tools.
pub fn default_registry() -> ToolRegistry {
    default_registry_with_azure_config(None)
}

/// Build a default tool registry with a custom Azure config directory.
pub fn default_registry_with_azure_config(azure_config_dir: Option<String>) -> ToolRegistry {
    let mut reg = ToolRegistry::new();
    reg.register(Box::new(CweLookupTool));
    reg.register(Box::new(TerraformTool));
    reg.register(Box::new(crate::azure_tool::AzureTool::new(
        azure_config_dir,
    )));
    reg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_operations() {
        let reg = default_registry();
        assert!(reg.get("cwe-lookup").is_some());
        assert!(reg.get("terraform").is_some());
        assert!(reg.get("nonexistent").is_none());
        assert!(reg.list().len() >= 2);
    }

    #[tokio::test]
    async fn test_cwe_lookup_tool() {
        let tool = CweLookupTool;
        let mut args = HashMap::new();
        args.insert("cwe_id".into(), serde_json::Value::String("CWE-89".into()));
        let params = ToolParams {
            action: "lookup".into(),
            args,
        };
        let result = tool.execute(&params).await.unwrap();
        assert!(result.success);
        assert!(result.output.contains("CWE-89"));
    }

    #[tokio::test]
    async fn test_cwe_lookup_not_found() {
        let tool = CweLookupTool;
        let mut args = HashMap::new();
        args.insert(
            "cwe_id".into(),
            serde_json::Value::String("CWE-99999".into()),
        );
        let params = ToolParams {
            action: "lookup".into(),
            args,
        };
        let result = tool.execute(&params).await.unwrap();
        assert!(!result.success);
    }

    #[tokio::test]
    async fn test_registry_execute() {
        let reg = default_registry();
        let mut args = HashMap::new();
        args.insert("cwe_id".into(), serde_json::Value::String("CWE-79".into()));
        let params = ToolParams {
            action: "lookup".into(),
            args,
        };
        let result = reg.execute("cwe-lookup", &params).await.unwrap();
        assert!(result.success);
    }

    #[tokio::test]
    async fn test_registry_not_found() {
        let reg = default_registry();
        let params = ToolParams {
            action: "x".into(),
            args: HashMap::new(),
        };
        let err = reg.execute("missing", &params).await.unwrap_err();
        assert!(matches!(err, ToolError::NotFound(_)));
    }

    #[test]
    fn test_tool_params_serde_roundtrip() {
        let mut args = HashMap::new();
        args.insert("cwe_id".into(), serde_json::json!("CWE-89"));
        args.insert("depth".into(), serde_json::json!(3));
        let params = ToolParams {
            action: "lookup".into(),
            args,
        };
        let json = serde_json::to_string(&params).unwrap();
        let deser: ToolParams = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.action, "lookup");
        assert_eq!(deser.args["cwe_id"], "CWE-89");
    }

    #[test]
    fn test_tool_result_serde_roundtrip() {
        let result = ToolResult {
            output: "Found 3 resources".into(),
            structured: Some(serde_json::json!({"count": 3})),
            success: true,
        };
        let json = serde_json::to_string(&result).unwrap();
        let deser: ToolResult = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.output, "Found 3 resources");
        assert!(deser.success);
        assert!(deser.structured.is_some());
    }

    #[test]
    fn test_tool_error_display_variants() {
        let cases: Vec<(ToolError, &str)> = vec![
            (ToolError::NotFound("missing".into()), "missing"),
            (ToolError::ExecutionFailed("boom".into()), "boom"),
            (ToolError::InvalidParams("bad arg".into()), "bad arg"),
            (ToolError::PermissionDenied("no access".into()), "no access"),
        ];
        for (err, expected) in cases {
            assert!(err.to_string().contains(expected));
        }
    }

    #[tokio::test]
    async fn test_cwe_lookup_missing_arg() {
        let tool = CweLookupTool;
        let params = ToolParams {
            action: "lookup".into(),
            args: HashMap::new(),
        };
        let err = tool.execute(&params).await.unwrap_err();
        assert!(matches!(err, ToolError::InvalidParams(_)));
    }
}
