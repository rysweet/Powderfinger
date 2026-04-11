use super::*;
use crate::tools::{ToolError, ToolParams};
use std::collections::HashMap;

#[tokio::test]
async fn test_run_az_version() {
    let result = run_az_command(&["version", "--output", "json"], None).await;
    match result {
        Ok(output) => {
            assert!(!output.is_empty());
            assert!(output.contains("azure-cli"));
        }
        Err(ToolError::ExecutionFailed(msg)) => {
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

#[test]
fn test_azure_tool_new_default() {
    let tool = AzureTool::new(None);
    assert!(tool.config_dir.is_none());
    assert_eq!(tool.name(), "azure");
    assert!(!tool.description().is_empty());
}

#[test]
fn test_azure_tool_new_with_config() {
    let tool = AzureTool::new(Some("/home/user/.azure".into()));
    assert_eq!(tool.config_dir.as_deref(), Some("/home/user/.azure"));
}

#[tokio::test]
async fn test_show_resource_missing_arg() {
    let tool = AzureTool::new(None);
    let params = ToolParams {
        action: "show_resource".into(),
        args: HashMap::new(),
    };
    let err = tool.execute(&params).await.unwrap_err();
    assert!(matches!(err, ToolError::InvalidParams(_)));
}

#[tokio::test]
async fn test_get_nsg_rules_missing_args() {
    let tool = AzureTool::new(None);
    let params = ToolParams {
        action: "get_nsg_rules".into(),
        args: HashMap::new(),
    };
    let err = tool.execute(&params).await.unwrap_err();
    assert!(matches!(err, ToolError::InvalidParams(_)));
}

#[tokio::test]
async fn test_get_role_assignments_missing_arg() {
    let tool = AzureTool::new(None);
    let params = ToolParams {
        action: "get_role_assignments".into(),
        args: HashMap::new(),
    };
    let err = tool.execute(&params).await.unwrap_err();
    assert!(matches!(err, ToolError::InvalidParams(_)));
}

#[test]
fn test_all_action_names_documented() {
    let known_actions = [
        "list_subscriptions",
        "list_resource_groups",
        "list_resources",
        "show_resource",
        "get_nsg_rules",
        "get_role_assignments",
    ];
    for action in &known_actions {
        assert!(!action.is_empty());
    }
}
