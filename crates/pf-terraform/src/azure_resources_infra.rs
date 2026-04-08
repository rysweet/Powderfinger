//! Azure infrastructure resource generators for previously unmapped resource types.

use crate::azure_resources::{has_misconfig, misconfig_comment};
use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

pub fn cosmos_db(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_cosmosdb_account", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("offer_type", "Standard")
        .attr_str("kind", "GlobalDocumentDB");

    block = block
        .block(HclBlock::nested("consistency_policy").attr_str("consistency_level", "Session"));
    block = block.block(
        HclBlock::nested("geo_location")
            .attr_ref("location", "azurerm_resource_group.killchain.location")
            .attr_int("failover_priority", 0),
    );

    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    } else {
        block = block.attr_bool("public_network_access_enabled", false);
    }
    if let Some(mc) = has_misconfig(misconfigs, "local_auth") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("local_authentication_disabled", false);
    }
    block
}

pub fn virtual_machine(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_linux_virtual_machine", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("size", "Standard_B1s")
        .attr_str("admin_username", "adminuser");

    block = block.block(
        HclBlock::nested("admin_ssh_key")
            .attr_str("username", "adminuser")
            .attr_ref("public_key", "var.ssh_public_key"),
    );
    block = block.block(
        HclBlock::nested("os_disk")
            .attr_str("caching", "ReadWrite")
            .attr_str("storage_account_type", "Standard_LRS"),
    );
    block = block.block(
        HclBlock::nested("source_image_reference")
            .attr_str("publisher", "Canonical")
            .attr_str("offer", "0001-com-ubuntu-server-jammy")
            .attr_str("sku", "22_04-lts")
            .attr_str("version", "latest"),
    );

    if let Some(mc) = has_misconfig(misconfigs, "password_auth") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("disable_password_authentication", false)
            .attr_str("admin_password", "P@ssw0rd123!");
    } else {
        block = block.attr_bool("disable_password_authentication", true);
    }
    if let Some(mc) = has_misconfig(misconfigs, "encryption") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("encryption_at_host_enabled", false);
    }
    block
}

pub fn container_instance(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_container_group", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("os_type", "Linux")
        .attr_str("ip_address_type", "Public");

    let mut container = HclBlock::nested("container")
        .attr_str("name", name)
        .attr_str("image", "mcr.microsoft.com/azuredocs/aci-helloworld:latest")
        .attr_str("cpu", "0.5")
        .attr_str("memory", "1.5");
    container = container.block(
        HclBlock::nested("ports")
            .attr_int("port", 80)
            .attr_str("protocol", "TCP"),
    );
    block = block.block(container);

    if let Some(mc) = has_misconfig(misconfigs, "privileged") {
        block = block.comment(&misconfig_comment(mc));
    }
    block
}

pub fn service_bus(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_servicebus_namespace", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("sku", "Standard");

    if let Some(mc) = has_misconfig(misconfigs, "local_auth") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("local_auth_enabled", true);
    } else {
        block = block.attr_bool("local_auth_enabled", false);
    }
    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    }
    block
}

pub fn event_hub(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_eventhub_namespace", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("sku", "Standard")
        .attr_int("capacity", 1);

    if let Some(mc) = has_misconfig(misconfigs, "local_auth") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("local_auth_enabled", true);
    } else {
        block = block.attr_bool("local_auth_enabled", false);
    }
    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    }
    block
}

pub fn app_insights(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_application_insights", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("application_type", "web");

    if let Some(mc) = has_misconfig(misconfigs, "local_auth") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("local_authentication_disabled", false);
    } else {
        block = block.attr_bool("local_authentication_disabled", true);
    }
    block
}

pub fn service_principal(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let app = HclBlock::resource("azuread_application", &format!("{name}_app"))
        .attr_str("display_name", name);
    let mut sp = HclBlock::resource("azuread_service_principal", "vulnerable").attr_ref(
        "client_id",
        &format!("azuread_application.{name}_app.client_id"),
    );

    if let Some(mc) = has_misconfig(misconfigs, "account_enabled") {
        sp = sp
            .comment(&misconfig_comment(mc))
            .attr_bool("account_enabled", true);
    } else {
        sp = sp.attr_bool("account_enabled", true);
    }
    // Return app first, then SP (order matters for dependencies)
    // Caller should handle this as two blocks
    let _ = app; // We return both via the generator
    sp
}

pub fn service_principal_with_app(name: &str, misconfigs: &[Misconfiguration]) -> Vec<HclBlock> {
    let app = HclBlock::resource("azuread_application", &format!("{name}_app"))
        .attr_str("display_name", name);
    let mut sp = HclBlock::resource("azuread_service_principal", "vulnerable").attr_ref(
        "client_id",
        &format!("azuread_application.{name}_app.client_id"),
    );
    if let Some(mc) = has_misconfig(misconfigs, "account_enabled") {
        sp = sp.comment(&misconfig_comment(mc));
    }
    sp = sp.attr_bool("account_enabled", true);
    vec![app, sp]
}

pub fn network_security_group(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_network_security_group", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        );

    if let Some(mc) = has_misconfig(misconfigs, "allow_all") {
        block = block.block(
            HclBlock::nested("security_rule")
                .comment(&misconfig_comment(mc))
                .attr_str("name", "allow-all-inbound")
                .attr_int("priority", 100)
                .attr_str("direction", "Inbound")
                .attr_str("access", "Allow")
                .attr_str("protocol", "*")
                .attr_str("source_port_range", "*")
                .attr_str("destination_port_range", "*")
                .attr_str("source_address_prefix", "*")
                .attr_str("destination_address_prefix", "*"),
        );
    }
    block
}

pub fn redis_cache(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    crate::azure_resources_infra2::redis_cache(name, misconfigs)
}
pub fn container_registry(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    crate::azure_resources_infra2::container_registry(name, misconfigs)
}
pub fn kubernetes_cluster(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    crate::azure_resources_infra2::kubernetes_cluster(name, misconfigs)
}
pub fn private_endpoint(name: &str, target_ref: &str, subresource: &str) -> HclBlock {
    crate::azure_resources_infra2::private_endpoint(name, target_ref, subresource)
}
pub fn app_service_plan(name: &str, sku: &str) -> HclBlock {
    crate::azure_resources_infra2::app_service_plan(name, sku)
}
pub fn diagnostic_setting(name: &str, target_ref: &str) -> HclBlock {
    crate::azure_resources_infra2::diagnostic_setting(name, target_ref)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[rustfmt::skip]
    fn mc(setting: &str) -> Misconfiguration { Misconfiguration { name: format!("test_{setting}"), description: format!("Test {setting}"), setting: setting.into(), vulnerable_value: serde_json::json!("bad"), secure_value: serde_json::json!("good"), cwe_ids: vec!["CWE-200".into()] } }
    #[test]
    fn test_cosmos_db() {
        let h = cosmos_db("cdb", &[mc("public_access")]).render();
        assert!(h.contains("azurerm_cosmosdb_account"));
        assert!(h.contains("public_network_access_enabled = true"));
    }
    #[test]
    fn test_virtual_machine() {
        let h = virtual_machine("vm", &[mc("password_auth")]).render();
        assert!(h.contains("azurerm_linux_virtual_machine"));
        assert!(h.contains("P@ssw0rd123!"));
    }
    #[test]
    fn test_container_instance() {
        let h = container_instance("ci", &[]).render();
        assert!(h.contains("azurerm_container_group"));
    }
    #[test]
    fn test_service_bus() {
        let h = service_bus("sb", &[mc("local_auth")]).render();
        assert!(h.contains("azurerm_servicebus_namespace"));
    }
    #[test]
    fn test_event_hub() {
        let h = event_hub("eh", &[mc("public_access")]).render();
        assert!(h.contains("azurerm_eventhub_namespace"));
    }
    #[test]
    fn test_app_insights() {
        let h = app_insights("ai", &[]).render();
        assert!(h.contains("azurerm_application_insights"));
    }
    #[test]
    fn test_nsg() {
        let h = network_security_group("nsg", &[mc("allow_all")]).render();
        assert!(h.contains("azurerm_network_security_group"));
    }
    #[test]
    fn test_service_principal() {
        let b = service_principal_with_app("sp", &[])
            .iter()
            .map(|b| b.render())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(b.contains("azuread_application"));
        assert!(b.contains("azuread_service_principal"));
    }
    #[test]
    fn test_first_half_balanced_braces() {
        let blocks = vec![
            cosmos_db("c", &[]).render(),
            virtual_machine("v", &[]).render(),
            container_instance("ci", &[]).render(),
            service_bus("sb", &[]).render(),
            event_hub("eh", &[]).render(),
            app_insights("ai", &[]).render(),
            network_security_group("nsg", &[]).render(),
        ];
        for hcl in &blocks {
            let o = hcl.chars().filter(|&c| c == '{').count();
            let cl = hcl.chars().filter(|&c| c == '}').count();
            assert_eq!(o, cl, "Unbalanced: {hcl}");
        }
    }
}
