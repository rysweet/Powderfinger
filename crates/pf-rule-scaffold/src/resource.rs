//! Mapping between user-friendly resource names and the canonical
//! `AzureResourceType` enum variant used by terrain rules, plus the snake_case
//! pattern string used by scanner rules.

use crate::ScaffoldError;

#[derive(Debug, Clone)]
pub struct ResourceSpec {
    /// Canonical Rust enum variant, e.g. "WebApp".
    pub rust_variant: String,
    /// Snake_case pattern used by scanner `resource_type_patterns`, e.g. "web_app".
    pub scanner_pattern: String,
    /// Short slug used when building resource names, e.g. "app".
    pub short: String,
}

/// Resolve a user-supplied resource string to a `ResourceSpec`.
///
/// Accepts kebab-case (`web-app`), snake_case (`web_app`), or Pascal (`WebApp`)
/// variants. Returns `UnknownResource` for anything not in the table.
pub fn resolve_resource(input: &str) -> Result<ResourceSpec, ScaffoldError> {
    let norm = input.trim().to_ascii_lowercase().replace('-', "_");
    let table: &[(&str, &str, &str)] = &[
        // (snake, PascalVariant, short)
        ("key_vault", "KeyVault", "kv"),
        ("web_app", "WebApp", "app"),
        ("function_app", "FunctionApp", "func"),
        ("storage_account", "StorageAccount", "sa"),
        ("sql_database", "SqlDatabase", "db"),
        ("cosmos_db", "CosmosDb", "cosmos"),
        ("virtual_machine", "VirtualMachine", "vm"),
        ("container_instance", "ContainerInstance", "ci"),
        ("service_bus", "ServiceBus", "sb"),
        ("event_hub", "EventHub", "eh"),
        ("log_analytics", "LogAnalytics", "log"),
        ("app_insights", "AppInsights", "ai"),
        ("managed_identity", "ManagedIdentity", "mi"),
        ("service_principal", "ServicePrincipal", "sp"),
        ("role_assignment", "RoleAssignment", "ra"),
        ("virtual_network", "VirtualNetwork", "vnet"),
        ("subnet", "Subnet", "subnet"),
        ("network_security_group", "NetworkSecurityGroup", "nsg"),
        ("api_management", "ApiManagement", "apim"),
        ("redis_cache", "RedisCache", "redis"),
        ("container_registry", "ContainerRegistry", "acr"),
        ("kubernetes_cluster", "KubernetesCluster", "aks"),
        ("resource_group", "ResourceGroup", "rg"),
        ("blob_container", "BlobContainer", "blob"),
        ("private_endpoint", "PrivateEndpoint", "pe"),
        ("app_service_plan", "AppServicePlan", "plan"),
        ("diagnostic_setting", "DiagnosticSetting", "diag"),
        ("entra_id_user", "EntraIdUser", "user"),
        ("entra_id_group", "EntraIdGroup", "grp"),
        ("entra_id_directory_role", "EntraIdDirectoryRole", "role"),
        ("app_registration", "AppRegistration", "appreg"),
        ("exchange_online_mailbox", "ExchangeOnlineMailbox", "mbx"),
        ("logic_app", "LogicApp", "la"),
        ("pim_role_assignment", "PimRoleAssignment", "pim"),
        ("access_policy", "AccessPolicy", "ap"),
    ];
    // Accept either snake or Pascal.
    for (snake, pascal, short) in table {
        if norm == *snake || input == *pascal || norm == pascal.to_ascii_lowercase() {
            return Ok(ResourceSpec {
                rust_variant: (*pascal).to_string(),
                scanner_pattern: (*snake).to_string(),
                short: (*short).to_string(),
            });
        }
    }
    Err(ScaffoldError::UnknownResource(input.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_snake_kebab_and_pascal() {
        assert_eq!(resolve_resource("web_app").unwrap().rust_variant, "WebApp");
        assert_eq!(resolve_resource("web-app").unwrap().rust_variant, "WebApp");
        assert_eq!(resolve_resource("WebApp").unwrap().rust_variant, "WebApp");
        assert_eq!(
            resolve_resource("storage-account").unwrap().scanner_pattern,
            "storage_account"
        );
    }

    #[test]
    fn rejects_unknown() {
        assert!(resolve_resource("unicorn_service").is_err());
    }
}
