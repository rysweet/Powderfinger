//! Azure resource property enrichment for investigation scanning.
//!
//! Queries `az resource show` in parallel for scannable resource types to
//! populate properties that the static scanner needs. Concurrency is bounded
//! by a semaphore to avoid overwhelming the Azure CLI.

use pf_agent::context::AzureResource;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Resource types worth enriching with `az resource show`.
const SCANNABLE_TYPES: &[&str] = &[
    "Microsoft.Storage/storageAccounts",
    "Microsoft.KeyVault/vaults",
    "Microsoft.Network/networkSecurityGroups",
    "Microsoft.OperationalInsights/workspaces",
    "Microsoft.Web/sites",
    "Microsoft.Sql/servers",
    "Microsoft.Sql/servers/databases",
    "Microsoft.DocumentDB/databaseAccounts",
    "Microsoft.ContainerRegistry/registries",
    "Microsoft.ContainerService/managedClusters",
    "Microsoft.Cache/Redis",
    "Microsoft.EventHub/namespaces",
    "Microsoft.ServiceBus/namespaces",
    "Microsoft.ApiManagement/service",
    "Microsoft.Network/frontDoors",
    "Microsoft.Network/applicationGateways",
    "Microsoft.Network/azureFirewalls",
    "Microsoft.Network/virtualNetworks",
    "Microsoft.Network/publicIPAddresses",
    "Microsoft.Insights/components",
    "Microsoft.Compute/disks",
];

const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const ROLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_QUERIES: usize = 200;
const MAX_CONCURRENT: usize = 10;

/// Enrich resources with properties from `az resource show`.
///
/// Only queries types that scanner rules care about, capped at [`MAX_QUERIES`].
/// Queries run in parallel bounded by [`MAX_CONCURRENT`].
pub async fn enrich_resource_properties(
    resources: &[AzureResource],
    config_dir: Option<&str>,
) -> Vec<AzureResource> {
    // Fetch role assignments in parallel with the enrichment work.
    let role_cfg = config_dir.map(String::from);
    let role_handle =
        tokio::spawn(async move { fetch_role_assignments(role_cfg.as_deref()).await });

    // Partition: scannable resources (up to MAX_QUERIES) vs pass-through.
    let mut to_enrich: Vec<(usize, AzureResource)> = Vec::new();
    let mut result: Vec<(usize, AzureResource)> = Vec::with_capacity(resources.len());
    let mut skipped_scannable: usize = 0;

    for (idx, r) in resources.iter().enumerate() {
        let is_scannable = SCANNABLE_TYPES
            .iter()
            .any(|t| r.resource_type.eq_ignore_ascii_case(t));
        if is_scannable && to_enrich.len() < MAX_QUERIES {
            to_enrich.push((idx, r.clone()));
        } else {
            if is_scannable {
                skipped_scannable += 1;
            }
            result.push((idx, r.clone()));
        }
    }

    if skipped_scannable > 0 {
        tracing::warn!(
            total_scannable = to_enrich.len() + skipped_scannable,
            max = MAX_QUERIES,
            skipped = skipped_scannable,
            "Enrichment cap reached; some scannable resources will not be enriched"
        );
    }

    // Spawn parallel enrichment tasks with semaphore-bounded concurrency.
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let mut join_set = JoinSet::new();

    for (idx, resource) in to_enrich {
        let permit = Arc::clone(&sem);
        let rid = resource.resource_id.clone();
        let cfg = config_dir.map(String::from);
        join_set.spawn(async move {
            let _permit = permit.acquire().await.expect("semaphore closed");
            let props = fetch_resource_properties(&rid, cfg.as_deref()).await;
            (idx, resource, props)
        });
    }

    let mut enriched_count: usize = 0;
    while let Some(Ok((idx, mut resource, props))) = join_set.join_next().await {
        if let Some(p) = props {
            resource.properties = p;
            enriched_count += 1;
        }
        result.push((idx, resource));
    }

    // Preserve original ordering.
    result.sort_by_key(|(idx, _)| *idx);
    let mut ordered: Vec<AzureResource> = result.into_iter().map(|(_, r)| r).collect();

    // Append role assignments.
    let role_resources = match role_handle.await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("Role assignment fetch failed: {e}");
            Vec::new()
        }
    };
    tracing::info!(
        role_assignments = role_resources.len(),
        "Fetched role assignments"
    );
    ordered.extend(role_resources);

    tracing::info!(
        enriched = enriched_count,
        total = ordered.len(),
        "Enrichment complete"
    );
    ordered
}

/// Fetch properties for a single resource via `az resource show`.
///
/// Returns `None` on any failure, but every failure mode is logged at
/// `warn!`/`debug!` so operators can distinguish "no properties" from
/// "az timed out", "az not installed", "az exited non-zero", or a parse
/// error in the JSON output.
async fn fetch_resource_properties(
    resource_id: &str,
    config_dir: Option<&str>,
) -> Option<HashMap<String, serde_json::Value>> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["resource", "show", "--ids", resource_id, "--output", "json"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    let output = match tokio::time::timeout(QUERY_TIMEOUT, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            tracing::warn!(resource_id, error = %e, "az resource show: spawn failed");
            return None;
        }
        Err(_) => {
            tracing::warn!(
                resource_id,
                timeout_secs = QUERY_TIMEOUT.as_secs(),
                "az resource show: timed out"
            );
            return None;
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(
            resource_id,
            status = ?output.status.code(),
            stderr = %stderr.trim(),
            "az resource show: non-zero exit"
        );
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let v: serde_json::Value = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(resource_id, error = %e, "az resource show: invalid JSON");
            return None;
        }
    };
    let props = match v.get("properties").and_then(|p| p.as_object()) {
        Some(p) => p,
        None => {
            tracing::debug!(resource_id, "az resource show: no .properties object");
            return None;
        }
    };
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
    let output = match tokio::time::timeout(ROLE_TIMEOUT, cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => o,
        Ok(Ok(o)) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            tracing::warn!(
                status = ?o.status.code(),
                stderr = %stderr.trim(),
                "az role assignment list: non-zero exit"
            );
            return Vec::new();
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "az role assignment list: spawn failed");
            return Vec::new();
        }
        Err(_) => {
            tracing::warn!(
                timeout_secs = ROLE_TIMEOUT.as_secs(),
                "az role assignment list: timed out"
            );
            return Vec::new();
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let raw: Vec<serde_json::Value> = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "az role assignment list: invalid JSON");
            return Vec::new();
        }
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

    #[test]
    fn test_max_queries_increased() {
        assert_eq!(MAX_QUERIES, 200);
    }

    #[test]
    fn test_concurrency_limit() {
        assert_eq!(MAX_CONCURRENT, 10);
    }

    #[test]
    fn test_role_timeout_is_60s() {
        assert_eq!(ROLE_TIMEOUT, Duration::from_secs(60));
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

    #[tokio::test]
    async fn test_enrich_preserves_non_scannable() {
        let resources = vec![AzureResource {
            resource_id: "/sub/rg/providers/Microsoft.Compute/virtualMachines/vm1".into(),
            resource_type: "Microsoft.Compute/virtualMachines".into(),
            name: "vm1".into(),
            resource_group: "rg".into(),
            location: "eastus".into(),
            properties: HashMap::from([("vmSize".into(), serde_json::json!("Standard_B1s"))]),
        }];
        let result = enrich_resource_properties(&resources, None).await;
        // The VM is not scannable so its properties should pass through unchanged.
        let vm = result.iter().find(|r| r.name == "vm1").unwrap();
        assert!(vm.properties.contains_key("vmSize"));
    }
}
