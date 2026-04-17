//! Normalize a `terraform show -json plan.out` document into the
//! `pf_agent::context::AzureResource` IR the static scanner consumes.
//!
//! This module is pure and stateless. It is exercised by both unit tests in
//! `tests/scan_plan_tests.rs` and by `scan_plan_cmd::run`.

use std::collections::HashMap;

use pf_agent::context::AzureResource;
use serde_json::Value;
use thiserror::Error;

/// Errors produced while normalizing a Terraform plan JSON document.
#[derive(Debug, Error)]
pub enum NormalizeError {
    #[error("plan JSON missing 'resource_changes' array")]
    MissingResourceChanges,
    #[error("invalid plan JSON: {0}")]
    Invalid(String),
}

/// Action set we treat as in-scope for shift-left scanning.
///
/// Returns true if the resource change is a create or update (including the
/// replace pattern `["delete", "create"]`).
pub fn is_in_scope_action(actions: &[String]) -> bool {
    let _ = actions;
    unimplemented!("scan_plan_normalize::is_in_scope_action — implementation pending")
}

/// Convert `snake_case` to `camelCase`.
///
/// Used to translate Terraform attribute names into the ARM-style camelCase
/// keys the static scanner rules look up.
pub fn snake_to_camel(s: &str) -> String {
    let _ = s;
    unimplemented!("scan_plan_normalize::snake_to_camel — implementation pending")
}

/// Recursively re-key a JSON value, converting all object keys from
/// `snake_case` to `camelCase` and applying the alias table for known
/// Terraform→ARM property name divergences.
///
/// Original snake_case keys are preserved alongside their camelCase
/// counterparts so rules expecting either shape continue to fire.
pub fn rekey_value(value: &Value) -> Value {
    let _ = value;
    unimplemented!("scan_plan_normalize::rekey_value — implementation pending")
}

/// Convert one Terraform `resource_changes[]` entry into an `AzureResource`.
///
/// Returns `None` if the change action is not in scope (delete, no-op, read).
pub fn change_to_resource(change: &Value) -> Option<AzureResource> {
    let _ = change;
    unimplemented!("scan_plan_normalize::change_to_resource — implementation pending")
}

/// Top-level: convert a parsed `terraform show -json` document into the
/// list of `AzureResource`s that should be passed to the static scanner.
pub fn plan_to_resources(plan: &Value) -> Result<Vec<AzureResource>, NormalizeError> {
    let _ = plan;
    unimplemented!("scan_plan_normalize::plan_to_resources — implementation pending")
}

/// Look up a Terraform→ARM property name alias.
///
/// Returns `Some(arm_name)` if the supplied snake_case key has a hand-mapped
/// ARM equivalent that differs from the mechanical camelCase form.
pub fn alias_for(snake_key: &str) -> Option<&'static str> {
    let _ = snake_key;
    unimplemented!("scan_plan_normalize::alias_for — implementation pending")
}

#[allow(dead_code)]
pub(crate) fn _suppress_unused_imports() {
    let _: HashMap<String, Value> = HashMap::new();
}
