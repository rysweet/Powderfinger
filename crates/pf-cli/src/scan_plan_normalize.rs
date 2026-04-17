//! Normalize a `terraform show -json plan.out` document into the
//! `pf_agent::context::AzureResource` IR the static scanner consumes.
//!
//! This module is pure and stateless. It is exercised by both unit tests in
//! `tests/scan_plan_tests.rs` and by `scan_plan_cmd::run`.

use std::collections::HashMap;

use pf_agent::context::AzureResource;
use serde_json::{Map, Value};
use thiserror::Error;

/// Errors produced while normalizing a Terraform plan JSON document.
#[derive(Debug, Error)]
pub enum NormalizeError {
    #[error("plan JSON missing 'resource_changes' array")]
    MissingResourceChanges,
    #[error("invalid plan JSON: {0}")]
    Invalid(String),
}

/// Hand-curated Terraform-snake → ARM-camel property aliases for cases where
/// a mechanical snake_case → camelCase conversion does not match the ARM key
/// the static scanner expects.
const ALIASES: &[(&str, &str)] = &[
    ("enable_https_traffic_only", "supportsHttpsTrafficOnly"),
    ("min_tls_version", "minimumTlsVersion"),
    ("allow_blob_public_access", "allowBlobPublicAccess"),
    ("threat_detection_policy", "threatDetectionPolicy"),
    ("administrator_login_password", "administratorLoginPassword"),
    ("administrator_login", "administratorLogin"),
];

/// Look up a Terraform→ARM property name alias.
///
/// Returns `Some(arm_name)` if the supplied snake_case key has a hand-mapped
/// ARM equivalent that should be used instead of (or in addition to) the
/// mechanical camelCase form.
pub fn alias_for(snake_key: &str) -> Option<&'static str> {
    ALIASES
        .iter()
        .find(|(k, _)| *k == snake_key)
        .map(|(_, v)| *v)
}

/// Action set we treat as in-scope for shift-left scanning.
///
/// Returns true if the resource change is a create or update (including the
/// replace pattern `["delete", "create"]`).
pub fn is_in_scope_action(actions: &[String]) -> bool {
    actions.iter().any(|a| a == "create" || a == "update")
}

/// Convert `snake_case` to `camelCase`.
///
/// Used to translate Terraform attribute names into the ARM-style camelCase
/// keys the static scanner rules look up.
pub fn snake_to_camel(s: &str) -> String {
    if !s.contains('_') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            for u in ch.to_uppercase() {
                out.push(u);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Recursively re-key a JSON value, converting object keys from snake_case to
/// camelCase and applying the alias table for known Terraform→ARM divergences.
///
/// Original snake_case keys are preserved alongside their camelCase
/// counterparts so rules expecting either shape continue to fire.
///
/// Consumes `value` by move so primitives and unchanged keys are not cloned
/// during recursion.
pub fn rekey_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let v_rekey = rekey_value(v);
                let alias = alias_for(&k);
                let camel_owned = {
                    let c = snake_to_camel(&k);
                    if c != k && Some(c.as_str()) != alias {
                        Some(c)
                    } else {
                        None
                    }
                };
                match (alias, camel_owned) {
                    (Some(a), Some(c)) => {
                        out.insert(a.to_string(), v_rekey.clone());
                        out.insert(c, v_rekey.clone());
                    }
                    (Some(a), None) => {
                        out.insert(a.to_string(), v_rekey.clone());
                    }
                    (None, Some(c)) => {
                        out.insert(c, v_rekey.clone());
                    }
                    (None, None) => {}
                }
                out.insert(k, v_rekey);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(rekey_value).collect()),
        other => other,
    }
}

/// Convert one Terraform `resource_changes[]` entry into an `AzureResource`.
///
/// Returns `None` if the change action is not in scope (delete, no-op, read).
pub fn change_to_resource(change: &Value) -> Option<AzureResource> {
    let obj = change.as_object()?;
    let resource_type = obj.get("type")?.as_str()?.to_string();
    let address = obj
        .get("address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let change_obj = obj.get("change")?.as_object()?;

    let actions: Vec<String> = change_obj
        .get("actions")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    if !is_in_scope_action(&actions) {
        return None;
    }

    let after = change_obj.get("after").cloned().unwrap_or(Value::Null);
    let properties: HashMap<String, Value> = match rekey_value(after) {
        Value::Object(map) => map.into_iter().collect(),
        _ => HashMap::new(),
    };

    let name = properties
        .get("name")
        .and_then(|v| v.as_str())
        .or_else(|| obj.get("name").and_then(|v| v.as_str()))
        .unwrap_or_default()
        .to_string();

    let resource_group = properties
        .get("resourceGroupName")
        .or_else(|| properties.get("resource_group_name"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let location = properties
        .get("location")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    Some(AzureResource {
        resource_id: address,
        resource_type,
        name,
        resource_group,
        location,
        properties,
    })
}

/// Top-level: convert a parsed `terraform show -json` document into the
/// list of `AzureResource`s that should be passed to the static scanner.
pub fn plan_to_resources(plan: &Value) -> Result<Vec<AzureResource>, NormalizeError> {
    let obj = plan
        .as_object()
        .ok_or_else(|| NormalizeError::Invalid("plan must be a JSON object".into()))?;
    let changes = obj
        .get("resource_changes")
        .ok_or(NormalizeError::MissingResourceChanges)?
        .as_array()
        .ok_or_else(|| NormalizeError::Invalid("'resource_changes' must be an array".into()))?;

    let mut out = Vec::new();
    for c in changes {
        if let Some(r) = change_to_resource(c) {
            out.push(r);
        }
    }
    Ok(out)
}
