//! Azure infrastructure resource generators (part 2) — Redis, ACR, AKS, PE, ASP, diagnostics.

use crate::azure_resources::{has_misconfig, misconfig_comment};
use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

pub fn redis_cache(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_redis_cache", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_int("capacity", 0)
        .attr_str("family", "C")
        .attr_str("sku_name", "Basic");
    if let Some(mc) = has_misconfig(misconfigs, "non_ssl_port") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("non_ssl_port_enabled", true);
    } else {
        block = block.attr_bool("non_ssl_port_enabled", false);
    }
    if let Some(mc) = has_misconfig(misconfigs, "tls_version") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_str("minimum_tls_version", "1.0");
    } else {
        block = block.attr_str("minimum_tls_version", "1.2");
    }
    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    } else {
        block = block.attr_bool("public_network_access_enabled", false);
    }
    block
}

pub fn container_registry(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_container_registry", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("sku", "Basic");
    if let Some(mc) = has_misconfig(misconfigs, "admin_enabled") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("admin_enabled", true);
    } else {
        block = block.attr_bool("admin_enabled", false);
    }
    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    }
    block
}

pub fn kubernetes_cluster(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_kubernetes_cluster", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("dns_prefix", name);
    block = block.block(
        HclBlock::nested("default_node_pool")
            .attr_str("name", "default")
            .attr_int("node_count", 1)
            .attr_str("vm_size", "Standard_B2s"),
    );
    block = block.block(HclBlock::nested("identity").attr_str("type", "SystemAssigned"));
    if let Some(mc) = has_misconfig(misconfigs, "rbac") {
        block = block.comment(&misconfig_comment(mc)).block(
            HclBlock::nested("azure_active_directory_role_based_access_control")
                .attr_bool("azure_rbac_enabled", false),
        );
    }
    if has_misconfig(misconfigs, "network_policy").is_some() {
        block = block.block(
            HclBlock::nested("network_profile")
                .comment("# MISCONFIG: network_policy omitted — no pod isolation")
                .attr_str("network_plugin", "azure"),
        );
    }
    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("private_cluster_enabled", false);
    }
    block
}

pub fn private_endpoint(name: &str, target_ref: &str, subresource: &str) -> HclBlock {
    HclBlock::resource("azurerm_private_endpoint", "killchain")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("subnet_id", "azurerm_subnet.killchain.id")
        .block(
            HclBlock::nested("private_service_connection")
                .attr_str("name", &format!("{name}-conn"))
                .attr_ref("private_connection_resource_id", target_ref)
                .attr_str_list("subresource_names", &[subresource])
                .attr_bool("is_manual_connection", false),
        )
}

pub fn app_service_plan(name: &str, sku: &str) -> HclBlock {
    HclBlock::resource("azurerm_service_plan", name)
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("os_type", "Linux")
        .attr_str("sku_name", sku)
}

pub fn diagnostic_setting(name: &str, target_ref: &str) -> HclBlock {
    HclBlock::resource("azurerm_monitor_diagnostic_setting", "killchain")
        .attr_str("name", name)
        .attr_ref("target_resource_id", target_ref)
        .attr_ref(
            "log_analytics_workspace_id",
            "azurerm_log_analytics_workspace.killchain.id",
        )
        .block(
            HclBlock::nested("metric")
                .attr_str("category", "AllMetrics")
                .attr_bool("enabled", true),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[rustfmt::skip]
    fn mc(setting: &str) -> Misconfiguration { Misconfiguration { name: format!("test_{setting}"), description: format!("Test {setting}"), setting: setting.into(), vulnerable_value: serde_json::json!("bad"), secure_value: serde_json::json!("good"), cwe_ids: vec!["CWE-200".into()] } }
    #[test]
    fn test_redis() {
        let h = redis_cache("rc", &[mc("non_ssl_port")]).render();
        assert!(h.contains("azurerm_redis_cache"));
        assert!(h.contains("non_ssl_port_enabled = true"));
    }
    #[test]
    fn test_acr() {
        let h = container_registry("cr", &[mc("admin_enabled")]).render();
        assert!(h.contains("azurerm_container_registry"));
        assert!(h.contains("admin_enabled = true"));
    }
    #[test]
    fn test_aks() {
        let h = kubernetes_cluster("aks", &[mc("public_access")]).render();
        assert!(h.contains("azurerm_kubernetes_cluster"));
        assert!(h.contains("private_cluster_enabled = false"));
    }
    #[test]
    fn test_pe() {
        let h = private_endpoint("pe", "r.id", "vault").render();
        assert!(h.contains("azurerm_private_endpoint"));
        assert!(h.contains("private_service_connection"));
    }
    #[test]
    fn test_asp() {
        let h = app_service_plan("plan", "B1").render();
        assert!(h.contains("azurerm_service_plan"));
        assert!(h.contains("sku_name = \"B1\""));
    }
    #[test]
    fn test_diag() {
        let h = diagnostic_setting("ds", "r.id").render();
        assert!(h.contains("azurerm_monitor_diagnostic_setting"));
    }
    #[test]
    fn test_balanced_braces() {
        let blocks = vec![
            redis_cache("rc", &[]).render(),
            container_registry("cr", &[]).render(),
            kubernetes_cluster("aks", &[]).render(),
            private_endpoint("pe", "r.id", "v").render(),
            app_service_plan("p", "B1").render(),
            diagnostic_setting("ds", "r.id").render(),
        ];
        for hcl in &blocks {
            let o = hcl.chars().filter(|&c| c == '{').count();
            let c = hcl.chars().filter(|&c| c == '}').count();
            assert_eq!(o, c, "Unbalanced: {hcl}");
        }
    }
}
