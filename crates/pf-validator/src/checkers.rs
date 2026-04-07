//! Azure resource checkers — query live infrastructure for validation probes.

use crate::executor::{ExecutionContext, az_query, tf_output};
use crate::probes::{Probe, ProbeResult};

/// Resolve web app URL from terraform outputs or az CLI query.
pub fn resolve_webapp_url(ctx: &ExecutionContext, rg: Option<&str>) -> Option<String> {
    if let Some(url) = tf_output(&ctx.chain_dir, "webapp_url") {
        return Some(url);
    }
    let rg = rg?;
    let host = az_query(&[
        "webapp",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[0].defaultHostName",
        "-o",
        "tsv",
    ])?;
    if host.is_empty() {
        None
    } else {
        Some(format!("https://{host}"))
    }
}

/// Check Key Vault exists and is accessible.
pub fn check_keyvault_exists(probe: &Probe, rg: &str) -> ProbeResult {
    let kv = az_query(&[
        "keyvault",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[].{name:name,publicAccess:properties.publicNetworkAccess}",
        "-o",
        "tsv",
    ]);
    match kv {
        Some(output) if !output.is_empty() => {
            let msg = format!("Key Vault(s) found in {rg}: {output}");
            ProbeResult::pass(probe, &msg).with_evidence(msg)
        }
        _ => ProbeResult::fail(probe, format!("No Key Vault found in {rg}")),
    }
}

/// Check Key Vault access policies are overly permissive.
pub fn check_keyvault_access(probe: &Probe, rg: &str) -> ProbeResult {
    let policies = az_query(&[
        "keyvault",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[0].properties.accessPolicies[].permissions",
        "-o",
        "json",
    ]);
    match policies {
        Some(output) if !output.is_empty() && output != "null" => {
            let overly_permissive = output.contains("all") || output.contains("list");
            let msg = format!("KV access policies: {output}");
            if overly_permissive {
                ProbeResult::pass(probe, "Overly permissive access policies found")
                    .with_evidence(msg)
            } else {
                ProbeResult::fail(probe, "Access policies are restrictive").with_evidence(msg)
            }
        }
        _ => ProbeResult::fail(probe, format!("No access policies found in {rg}")),
    }
}

/// Check diagnostic settings forward to log analytics.
pub fn check_diagnostic_settings(probe: &Probe, rg: &str) -> ProbeResult {
    let app = az_query(&[
        "webapp",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[0].id",
        "-o",
        "tsv",
    ]);
    match app {
        Some(app_id) if !app_id.is_empty() => {
            let diag = az_query(&[
                "monitor",
                "diagnostic-settings",
                "list",
                "--resource",
                &app_id,
                "--query",
                "value[].{name:name,workspace:workspaceId}",
                "-o",
                "tsv",
            ]);
            match diag {
                Some(output) if !output.is_empty() => {
                    let msg = format!("Diagnostic settings found: {output}");
                    ProbeResult::pass(probe, &msg).with_evidence(msg)
                }
                _ => ProbeResult::fail(probe, "No diagnostic settings found on web app"),
            }
        }
        _ => ProbeResult::fail(probe, format!("No web app found in {rg}")),
    }
}

/// Check web app exists and responds.
pub fn check_webapp_exists(probe: &Probe, rg: &str) -> ProbeResult {
    let app = az_query(&[
        "webapp",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[0].{name:name,url:defaultHostName,state:state}",
        "-o",
        "tsv",
    ]);
    match app {
        Some(output) if !output.is_empty() => {
            let msg = format!("Web app in {rg}: {output}");
            ProbeResult::pass(probe, &msg).with_evidence(msg)
        }
        _ => ProbeResult::fail(probe, format!("No web app found in {rg}")),
    }
}

/// Check Log Analytics workspace and optionally query for evidence.
pub fn check_log_analytics(probe: &Probe, rg: &str) -> ProbeResult {
    let ws = az_query(&[
        "monitor",
        "log-analytics",
        "workspace",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[0].{name:name,id:customerId}",
        "-o",
        "tsv",
    ]);
    match ws {
        Some(output) if !output.trim().is_empty() => {
            let ws_name = output.trim().split('\t').next().unwrap_or("").trim();
            if let Some(ref query) = probe.command {
                let log_result = az_query(&[
                    "monitor",
                    "log-analytics",
                    "query",
                    "--workspace",
                    ws_name,
                    "--analytics-query",
                    query,
                    "-o",
                    "tsv",
                ]);
                match log_result {
                    Some(data) if !data.trim().is_empty() => {
                        let msg = format!("Log query matched in workspace {ws_name}");
                        ProbeResult::pass(probe, &msg).with_evidence(data)
                    }
                    _ => ProbeResult::fail(
                        probe,
                        format!("Workspace {ws_name} exists but query returned no results"),
                    ),
                }
            } else {
                let msg = format!("Log Analytics workspace in {rg}: {ws_name}");
                ProbeResult::pass(probe, &msg).with_evidence(msg)
            }
        }
        _ => ProbeResult::fail(probe, format!("No Log Analytics workspace found in {rg}")),
    }
}

/// Check role assignments in a resource group.
/// Looks for privileged roles (Owner, Contributor, User Access Administrator).
pub fn check_role_assignments(probe: &Probe, rg: &str) -> ProbeResult {
    let roles = az_query(&[
        "role",
        "assignment",
        "list",
        "--resource-group",
        rg,
        "--query",
        "[].roleDefinitionName",
        "-o",
        "tsv",
    ]);
    match roles {
        Some(output) if !output.trim().is_empty() => {
            let role_names: Vec<&str> = output.trim().lines().collect();
            let privileged = ["Owner", "Contributor", "User Access Administrator"];
            let found: Vec<&&str> = role_names
                .iter()
                .filter(|r| privileged.contains(&r.trim()))
                .collect();
            if !found.is_empty() {
                let msg = format!("{} privileged role(s) on {rg}: {:?}", found.len(), found);
                ProbeResult::pass(probe, &msg).with_evidence(msg)
            } else {
                let msg = format!("{} roles on {rg} but none privileged", role_names.len());
                ProbeResult::fail(probe, &msg)
            }
        }
        Some(output) => match output.trim().parse::<usize>() {
            Ok(0) | Err(_) => ProbeResult::fail(probe, format!("No role assignments on {rg}")),
            Ok(n) => {
                let msg = format!("{n} role assignments on {rg}");
                ProbeResult::pass(probe, &msg).with_evidence(msg)
            }
        },
        None => ProbeResult::fail(probe, "Failed to query role assignments"),
    }
}

/// List all resources in a resource group as a generic check.
pub fn check_resource_group_resources(probe: &Probe, rg: &str) -> ProbeResult {
    let resources = az_query(&[
        "resource",
        "list",
        "--resource-group",
        rg,
        "--query",
        "length(@)",
        "-o",
        "tsv",
    ]);
    match resources {
        Some(count) => match count.trim().parse::<usize>() {
            Ok(n) => {
                let msg = format!("{n} resources in {rg}");
                if n > 0 {
                    ProbeResult::pass(probe, &msg).with_evidence(msg)
                } else {
                    ProbeResult::fail(probe, &msg)
                }
            }
            Err(e) => ProbeResult::fail(
                probe,
                format!("Failed to parse resource count '{count}': {e}"),
            ),
        },
        None => ProbeResult::fail(probe, "Failed to query resources"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_webapp_url_no_rg() {
        let ctx = ExecutionContext::new("/tmp/test");
        assert!(resolve_webapp_url(&ctx, None).is_none());
    }
}
