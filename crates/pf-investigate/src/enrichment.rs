//! Azure resource property enrichment for investigation scanning.
//!
//! Queries `az resource show` for scannable resource types to populate
//! properties that the static scanner needs.

use pf_agent::context::AzureResource;
use std::collections::HashMap;
use std::time::Duration;

/// Resource types worth enriching with `az resource show`.
const SCANNABLE_TYPES: &[&str] = &[
    "Microsoft.Storage/storageAccounts",
    "Microsoft.KeyVault/vaults",
    "Microsoft.Network/networkSecurityGroups",
    "Microsoft.OperationalInsights/workspaces",
    "Microsoft.Web/sites",
];

const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_QUERIES: u32 = 50;

/// Enrich resources with properties from `az resource show`.
/// Only queries types that scanner rules care about, capped at 50 queries.
pub async fn enrich_resource_properties(
    resources: &[AzureResource],
    config_dir: Option<&str>,
) -> Vec<AzureResource> {
    let mut result: Vec<AzureResource> = Vec::with_capacity(resources.len());
    let mut queries = 0u32;

    // Also fetch role assignments separately (they aren't in resource list)
    let role_resources = fetch_role_assignments(config_dir).await;
    tracing::info!(
        role_assignments = role_resources.len(),
        "Fetched role assignments"
    );

    for r in resources {
        let is_scannable = SCANNABLE_TYPES
            .iter()
            .any(|t| r.resource_type.eq_ignore_ascii_case(t));
        if is_scannable
            && queries < MAX_QUERIES
            && let Some(enriched) = fetch_resource_properties(&r.resource_id, config_dir).await
        {
            let mut clone = r.clone();
            clone.properties = enriched;
            result.push(clone);
            queries += 1;
            continue;
        }
        result.push(r.clone());
    }

    result.extend(role_resources);
    tracing::info!(
        enriched = queries,
        total = result.len(),
        "Enrichment complete"
    );
    result
}

/// Fetch properties for a single resource via `az resource show`.
async fn fetch_resource_properties(
    resource_id: &str,
    config_dir: Option<&str>,
) -> Option<HashMap<String, serde_json::Value>> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["resource", "show", "--ids", resource_id, "--output", "json"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    let output = tokio::time::timeout(QUERY_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).ok()?;
    let props = v.get("properties")?.as_object()?;
    let mut map = HashMap::new();
    for (k, val) in props {
        map.insert(k.clone(), val.clone());
    }
    Some(map)
}

/// Fetch role assignments via `az role assignment list`.
async fn fetch_role_assignments(config_dir: Option<&str>) -> Vec<AzureResource> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["role", "assignment", "list", "--all", "--output", "json"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    let output = match tokio::time::timeout(QUERY_TIMEOUT, cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let raw: Vec<serde_json::Value> = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    raw.iter()
        .filter_map(|v| {
            let role_name = v
                .get("roleDefinitionName")
                .and_then(|r| r.as_str())
                .unwrap_or("Unknown");
            let scope = v.get("scope").and_then(|s| s.as_str()).unwrap_or("");
            let mut props = HashMap::new();
            props.insert(
                "roleDefinitionName".into(),
                serde_json::Value::String(role_name.into()),
            );
            props.insert("scope".into(), serde_json::Value::String(scope.into()));
            Some(AzureResource {
                resource_id: v.get("id")?.as_str()?.to_string(),
                resource_type: "Microsoft.Authorization/roleAssignments".into(),
                name: role_name.into(),
                resource_group: "subscription".into(),
                location: "global".into(),
                properties: props,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scannable_types_not_empty() {
        assert!(!SCANNABLE_TYPES.is_empty());
    }

    #[test]
    fn test_scannable_types_case() {
        for t in SCANNABLE_TYPES {
            assert!(t.contains('/'), "Type must be fully qualified: {t}");
        }
    }

    #[tokio::test]
    async fn test_enrich_empty_resources() {
        let result = enrich_resource_properties(&[], None).await;
        // May have role assignments from local az, or empty if no az
        let _ = result;
    }

    #[tokio::test]
    async fn test_fetch_properties_invalid_id() {
        let result = fetch_resource_properties("/nonexistent/resource/id", None).await;
        assert!(result.is_none());
    }
}
