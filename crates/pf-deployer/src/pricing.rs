//! Static Azure pricing table for pre-flight cost estimation.
//!
//! Prices are **approximate** monthly USD per resource instance,
//! region-agnostic (roughly East US / West Europe list prices as of
//! mid-2024). Sourced from the public Azure retail pricing pages:
//!
//! - <https://azure.microsoft.com/en-us/pricing/details/storage/blobs/>
//! - <https://azure.microsoft.com/en-us/pricing/details/virtual-machines/linux/>
//! - <https://azure.microsoft.com/en-us/pricing/details/azure-sql-database/single/>
//! - <https://azure.microsoft.com/en-us/pricing/details/key-vault/>
//! - <https://azure.microsoft.com/en-us/pricing/details/monitor/>
//! - <https://azure.microsoft.com/en-us/pricing/details/cosmos-db/>
//! - <https://azure.microsoft.com/en-us/pricing/details/functions/>
//! - <https://azure.microsoft.com/en-us/pricing/details/app-service/linux/>
//! - <https://azure.microsoft.com/en-us/pricing/details/virtual-network/>
//! - <https://azure.microsoft.com/en-us/pricing/details/ip-addresses/>
//! - <https://azure.microsoft.com/en-us/pricing/details/network-watcher/>
//!
//! These are coarse, rounded estimates used as a safety rail, **not**
//! a billing source of truth. Always cross-check with the Azure
//! Pricing Calculator for production workloads.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Hours per month used to convert hourly list price → monthly USD.
pub const HOURS_PER_MONTH: f64 = 730.0;

/// Approximate monthly USD price for a single instance of an Azure
/// resource type, keyed by the `terraform` resource type name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePrice {
    /// Canonical logical name (e.g. `storage_account`).
    pub logical: &'static str,
    /// Approximate monthly USD cost per instance.
    pub monthly_usd: f64,
    /// Short note about the assumption (SKU, tier, region class).
    pub note: &'static str,
}

impl ResourcePrice {
    const fn new(logical: &'static str, monthly_usd: f64, note: &'static str) -> Self {
        Self {
            logical,
            monthly_usd,
            note,
        }
    }
}

/// The authoritative pricing table. Each entry maps one-or-more
/// `azurerm_*` terraform resource types to a logical price row.
///
/// # Canonical logical buckets (required by task)
///
/// * `storage_account`, `virtual_machine`, `sql_database`, `key_vault`,
///   `log_analytics`, `cosmosdb_account`, `function_app`,
///   `app_service_plan`, `network_interface`, `public_ip`, `nsg`, `vnet`.
///
/// Additional entries cover common Powderfinger resources so estimates
/// stay meaningful; unknown resources fall back to `DEFAULT_PRICE`.
#[rustfmt::skip]
pub fn pricing_table() -> HashMap<&'static str, ResourcePrice> {
    let rows: &[(&'static str, ResourcePrice)] = &[
        // --- Compute --------------------------------------------------
        ("azurerm_linux_virtual_machine",
            ResourcePrice::new("virtual_machine", 0.0496 * HOURS_PER_MONTH,
                "B2s Linux (~$36/mo)")),
        ("azurerm_windows_virtual_machine",
            ResourcePrice::new("virtual_machine", 0.094 * HOURS_PER_MONTH,
                "B2s Windows (~$69/mo)")),
        ("azurerm_virtual_machine",
            ResourcePrice::new("virtual_machine", 0.0496 * HOURS_PER_MONTH,
                "generic VM (~$36/mo)")),
        ("azurerm_kubernetes_cluster",
            ResourcePrice::new("aks_cluster", 73.0,
                "AKS Standard tier uptime SLA (~$73/mo)")),
        ("azurerm_container_group",
            ResourcePrice::new("container_group", 35.0,
                "1 vCPU / 1.5GB continuous (~$35/mo)")),
        ("azurerm_container_registry",
            ResourcePrice::new("container_registry", 20.0,
                "ACR Standard (~$20/mo)")),

        // --- App hosting ---------------------------------------------
        ("azurerm_service_plan",
            ResourcePrice::new("app_service_plan", 54.75,
                "B1 Linux plan (~$55/mo)")),
        ("azurerm_app_service_plan",
            ResourcePrice::new("app_service_plan", 54.75,
                "B1 plan (~$55/mo)")),
        ("azurerm_linux_web_app",
            ResourcePrice::new("web_app", 0.0,
                "billed via service plan")),
        ("azurerm_linux_function_app",
            ResourcePrice::new("function_app", 15.0,
                "Consumption plan light usage (~$15/mo)")),
        ("azurerm_windows_function_app",
            ResourcePrice::new("function_app", 15.0,
                "Consumption plan light usage (~$15/mo)")),
        ("azurerm_logic_app_standard",
            ResourcePrice::new("logic_app", 35.0,
                "WS1 workflow standard (~$35/mo)")),

        // --- Data -----------------------------------------------------
        ("azurerm_storage_account",
            ResourcePrice::new("storage_account", 5.0,
                "LRS hot, <100GB (~$5/mo)")),
        ("azurerm_storage_container",
            ResourcePrice::new("storage_container", 0.0,
                "billed via storage account")),
        ("azurerm_mssql_server",
            ResourcePrice::new("sql_server", 0.0,
                "billed via contained databases")),
        ("azurerm_mssql_database",
            ResourcePrice::new("sql_database", 15.0,
                "Basic tier 5 DTU (~$5/mo) or S0 (~$15/mo)")),
        ("azurerm_sql_database",
            ResourcePrice::new("sql_database", 15.0,
                "Basic/S0 equivalent (~$15/mo)")),
        ("azurerm_cosmosdb_account",
            ResourcePrice::new("cosmosdb_account", 24.0,
                "400 RU/s provisioned (~$24/mo)")),
        ("azurerm_redis_cache",
            ResourcePrice::new("redis_cache", 16.0,
                "Basic C0 250MB (~$16/mo)")),

        // --- Security & identity -------------------------------------
        ("azurerm_key_vault",
            ResourcePrice::new("key_vault", 3.0,
                "Standard, light operations (~$3/mo)")),
        ("azurerm_user_assigned_identity",
            ResourcePrice::new("user_assigned_identity", 0.0,
                "no direct cost")),
        ("azurerm_role_assignment",
            ResourcePrice::new("role_assignment", 0.0,
                "no direct cost")),
        ("azurerm_key_vault_access_policy",
            ResourcePrice::new("key_vault_access_policy", 0.0,
                "no direct cost")),
        ("azurerm_pim_eligible_role_assignment",
            ResourcePrice::new("pim_role_assignment", 0.0,
                "Entra ID P2 required, not billed per assignment")),

        // --- Observability -------------------------------------------
        ("azurerm_log_analytics_workspace",
            ResourcePrice::new("log_analytics", 10.0,
                "Pay-as-you-go, <5 GB ingestion (~$10/mo)")),
        ("azurerm_application_insights",
            ResourcePrice::new("application_insights", 5.0,
                "workspace-based, light telemetry (~$5/mo)")),
        ("azurerm_monitor_diagnostic_setting",
            ResourcePrice::new("diagnostic_setting", 0.0,
                "no direct cost, routed to LA / storage")),

        // --- Networking ----------------------------------------------
        ("azurerm_virtual_network",
            ResourcePrice::new("vnet", 0.0,
                "VNets themselves are free")),
        ("azurerm_subnet",
            ResourcePrice::new("subnet", 0.0,
                "no direct cost")),
        ("azurerm_network_security_group",
            ResourcePrice::new("nsg", 0.0,
                "NSGs themselves are free")),
        ("azurerm_network_interface",
            ResourcePrice::new("network_interface", 0.0,
                "NICs themselves are free")),
        ("azurerm_public_ip",
            ResourcePrice::new("public_ip", 3.65,
                "Standard Static IPv4 (~$3.65/mo)")),
        ("azurerm_private_endpoint",
            ResourcePrice::new("private_endpoint", 7.3,
                "1 endpoint unit ~$0.01/hr (~$7/mo)")),

        // --- Messaging -----------------------------------------------
        ("azurerm_servicebus_namespace",
            ResourcePrice::new("servicebus_namespace", 10.0,
                "Basic tier (~$10/mo)")),
        ("azurerm_eventhub_namespace",
            ResourcePrice::new("eventhub_namespace", 11.0,
                "Basic tier 1 TU (~$11/mo)")),
        ("azurerm_api_management",
            ResourcePrice::new("api_management", 50.0,
                "Consumption tier light (~$50/mo)")),

        // --- Meta / zero-cost ----------------------------------------
        ("azurerm_resource_group",
            ResourcePrice::new("resource_group", 0.0,
                "no direct cost")),
    ];

    rows.iter().cloned().collect()
}

/// Price used when a resource type is not in the table. Chosen to be
/// small-but-nonzero so unexpected resources still nudge the estimate
/// upwards and are visible in reports.
pub const DEFAULT_PRICE: ResourcePrice = ResourcePrice::new(
    "unknown",
    2.0,
    "default fallback for unrecognized resource types (~$2/mo)",
);

/// Look up a price row for a terraform resource type (e.g.
/// `azurerm_storage_account`). Returns `DEFAULT_PRICE` when unknown.
pub fn lookup(resource_type: &str) -> ResourcePrice {
    pricing_table()
        .get(resource_type)
        .cloned()
        .unwrap_or_else(|| DEFAULT_PRICE.clone())
}

/// Return the set of canonical logical buckets the task contract
/// guarantees. Used by tests to assert table coverage.
pub fn required_logical_buckets() -> &'static [&'static str] {
    &[
        "storage_account",
        "virtual_machine",
        "sql_database",
        "key_vault",
        "log_analytics",
        "cosmosdb_account",
        "function_app",
        "app_service_plan",
        "network_interface",
        "public_ip",
        "nsg",
        "vnet",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_contains_all_required_logical_buckets() {
        let table = pricing_table();
        let logicals: std::collections::HashSet<&str> = table.values().map(|p| p.logical).collect();
        for bucket in required_logical_buckets() {
            assert!(
                logicals.contains(bucket),
                "pricing table missing logical bucket `{bucket}`"
            );
        }
    }

    #[test]
    fn lookup_unknown_falls_back_to_default() {
        let price = lookup("azurerm_does_not_exist");
        assert_eq!(price.logical, DEFAULT_PRICE.logical);
        assert!(price.monthly_usd > 0.0);
    }

    #[test]
    fn lookup_known_resources_have_nonnegative_prices() {
        for (k, v) in pricing_table() {
            assert!(v.monthly_usd >= 0.0, "{k} had negative price");
        }
    }

    #[test]
    fn vm_price_is_in_sane_range() {
        let p = lookup("azurerm_linux_virtual_machine");
        assert!(p.monthly_usd > 10.0 && p.monthly_usd < 500.0);
    }
}
