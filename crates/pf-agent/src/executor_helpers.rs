//! Helper functions for the executor: model normalization, tool schemas, client setup.

use rustyclawd_core::client::Client;

/// Normalize model names for Copilot API compatibility.
/// Copilot uses names like "claude-sonnet-4" not "claude-sonnet-4-20250514".
pub(crate) fn normalize_model(model: &str) -> String {
    let stripped = strip_date_suffix(model);
    match stripped.as_str() {
        "gpt-4o" | "gpt-4o-mini" | "gpt-4" | "gpt-4-turbo" => stripped,
        s if s.starts_with("claude-") => stripped,
        s if s.starts_with("o1") || s.starts_with("o3") || s.starts_with("o4") => stripped,
        _ => stripped,
    }
}

fn strip_date_suffix(model: &str) -> String {
    let bytes = model.as_bytes();
    if bytes.len() > 9 {
        let suffix_start = bytes.len() - 9;
        if bytes[suffix_start] == b'-'
            && bytes[suffix_start + 1..].iter().all(|b| b.is_ascii_digit())
        {
            return model[..suffix_start].to_string();
        }
    }
    model.to_string()
}

/// JSON Schema definitions for each tool, used by RustyClawd's tool loop.
pub(crate) fn tool_schema(tool_name: &str) -> serde_json::Value {
    match tool_name {
        "azure" => serde_json::json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list_subscriptions", "list_resource_groups", "list_resources",
                             "show_resource", "get_nsg_rules", "get_role_assignments"],
                    "description": "Azure CLI action to perform"
                },
                "subscription_id": { "type": "string", "description": "Azure subscription ID" },
                "resource_group": { "type": "string", "description": "Resource group name" },
                "resource_id": { "type": "string", "description": "Full Azure resource ID" },
                "nsg_name": { "type": "string", "description": "Network Security Group name" }
            },
            "required": ["action"]
        }),
        "cwe-lookup" => serde_json::json!({
            "type": "object",
            "properties": {
                "action": { "type": "string", "const": "lookup" },
                "cwe_id": { "type": "string", "description": "CWE ID e.g. CWE-89" }
            },
            "required": ["cwe_id"]
        }),
        "terraform" => serde_json::json!({
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list-resources"] },
                "dir": { "type": "string" }
            },
            "required": ["action"]
        }),
        _ => {
            serde_json::json!({ "type": "object", "properties": { "action": { "type": "string" } } })
        }
    }
}

/// Build a RustyClawd client from environment, trying Copilot first, then Anthropic.
pub async fn build_rustyclawd_client() -> Result<Client, String> {
    use rustyclawd_core::client::Config;
    use std::sync::Once;

    // Copilot API requires a recognized integration ID for chat completions.
    // Use Once to set this exactly once in a thread-safe way (no unsafe needed after init).
    static SET_INTEGRATION_ID: Once = Once::new();
    SET_INTEGRATION_ID.call_once(|| {
        if std::env::var("GITHUB_COPILOT_INTEGRATION_ID").is_err() {
            // SAFETY: called exactly once via std::sync::Once before any concurrent env reads.
            unsafe { std::env::set_var("GITHUB_COPILOT_INTEGRATION_ID", "copilot-developer-cli") };
        }
    });

    if let Ok(client) = Client::new_copilot().await {
        tracing::info!("Using Copilot backend for investigation agents");
        return Ok(client);
    }

    if let Ok(config) = Config::from_default_location().await
        && let Ok(client) = Client::new(config)
    {
        tracing::info!("Using Anthropic backend for investigation agents");
        return Ok(client);
    }

    Err("No LLM backend available. Need Copilot or Anthropic credentials.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_model_strips_date_suffix() {
        assert_eq!(
            normalize_model("claude-sonnet-4-20250514"),
            "claude-sonnet-4"
        );
        assert_eq!(normalize_model("claude-sonnet-4"), "claude-sonnet-4");
        assert_eq!(normalize_model("gpt-4o"), "gpt-4o");
        assert_eq!(normalize_model("o3-20241022"), "o3");
    }

    #[test]
    fn test_strip_date_suffix() {
        assert_eq!(strip_date_suffix("model-20250514"), "model");
        assert_eq!(strip_date_suffix("model"), "model");
        assert_eq!(
            strip_date_suffix("claude-sonnet-4-20250514"),
            "claude-sonnet-4"
        );
        assert_eq!(strip_date_suffix("short"), "short");
    }

    #[test]
    fn test_tool_schema_azure() {
        let schema = tool_schema("azure");
        assert!(schema["properties"]["action"].is_object());
    }
}
