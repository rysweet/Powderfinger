//! Additional Azure resource template functions (split from azure_resources).

use crate::azure_resources::{has_misconfig, misconfig_comment};
use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

pub fn sql_server(name: &str, admin_login: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_mssql_server", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("version", "12.0")
        .attr_str("administrator_login", admin_login);

    if let Some(mc) = has_misconfig(misconfigs, "admin_password") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_str("administrator_login_password", "P@ssw0rd123!");
    } else {
        block = block.attr_ref("administrator_login_password", "var.sql_admin_password");
    }

    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("public_network_access_enabled", true);
    } else {
        block = block.attr_bool("public_network_access_enabled", false);
    }

    if let Some(mc) = has_misconfig(misconfigs, "threat_detection") {
        block = block.comment(&misconfig_comment(mc));
        // Threat detection deliberately disabled — SQL injection attacks undetected
    } else {
        block = block.block(
            HclBlock::nested("threat_detection_policy")
                .attr_str("state", "Enabled")
                .attr_int("retention_days", 30),
        );
    }

    block
}

pub fn sql_database(name: &str, server_ref: &str) -> HclBlock {
    HclBlock::resource("azurerm_mssql_database", "vulnerable")
        .attr_str("name", name)
        .attr_ref("server_id", &format!("{server_ref}.id"))
        .attr_str("sku_name", "Basic")
}

pub fn log_analytics_workspace(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_log_analytics_workspace", "killchain")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("sku", "PerGB2018");

    if let Some(mc) = has_misconfig(misconfigs, "retention_in_days")
        .or_else(|| has_misconfig(misconfigs, "retention_days"))
    {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_int("retention_in_days", 30);
    } else {
        block = block.attr_int("retention_in_days", 90);
    }

    block
}

pub fn virtual_network(name: &str, address_space: &[&str]) -> HclBlock {
    HclBlock::resource("azurerm_virtual_network", "killchain")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str_list("address_space", address_space)
}

pub fn subnet(name: &str, vnet_ref: &str, prefixes: &[&str]) -> HclBlock {
    HclBlock::resource("azurerm_subnet", "killchain")
        .attr_str("name", name)
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("virtual_network_name", &format!("{vnet_ref}.name"))
        .attr_str_list("address_prefixes", prefixes)
}

pub fn managed_identity(name: &str) -> HclBlock {
    HclBlock::resource("azurerm_user_assigned_identity", "killchain")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
}

pub fn role_assignment(
    scope_ref: &str,
    role: &str,
    principal_ref: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_role_assignment", "killchain")
        .attr_ref("scope", scope_ref)
        .attr_ref("principal_id", principal_ref);

    if let Some(mc) = has_misconfig(misconfigs, "role_definition") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_str("role_definition_name", "Owner");
    } else {
        block = block.attr_str("role_definition_name", role);
    }

    block
}

pub fn api_management(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_api_management", "killchain")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("publisher_name", "Killchain")
        .attr_str("publisher_email", "admin@killchain.test")
        .attr_str("sku_name", "Developer_1");

    if let Some(mc) = has_misconfig(misconfigs, "subscription_required") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_str("min_api_version", "2019-12-01");
    }
    block
}

pub fn blob_container(name: &str, storage_ref: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_storage_container", name)
        .attr_str("name", name)
        .attr_ref("storage_account_name", &format!("{storage_ref}.name"));

    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_str("container_access_type", "blob");
    } else {
        block = block.attr_str("container_access_type", "private");
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_misconfig(setting: &str) -> Misconfiguration {
        Misconfiguration {
            name: format!("test_{setting}"),
            description: format!("Test misconfig for {setting}"),
            setting: setting.into(),
            vulnerable_value: serde_json::json!("bad"),
            secure_value: serde_json::json!("good"),
            cwe_ids: vec!["CWE-200".into()],
        }
    }

    #[test]
    fn test_sql_server_weak_password() {
        let hcl = sql_server("sql", "sqladmin", &[test_misconfig("admin_password")]).render();
        assert!(hcl.contains("P@ssw0rd123!"));
    }

    #[test]
    fn test_vnet_subnet_identity() {
        assert!(
            virtual_network("vn", &["10.0.0.0/16"])
                .render()
                .contains("address_space")
        );
        assert!(
            subnet("sn", "vnet.kc", &["10.0.1.0/24"])
                .render()
                .contains("address_prefixes")
        );
        assert!(
            managed_identity("id")
                .render()
                .contains("azurerm_user_assigned_identity")
        );
    }

    #[test]
    fn test_role_assignment_overprivileged() {
        let hcl = role_assignment(
            "rg.id",
            "Reader",
            "id.pid",
            &[test_misconfig("role_definition")],
        )
        .render();
        assert!(hcl.contains("role_definition_name = \"Owner\""));
    }

    #[test]
    fn test_ext_blocks_have_balanced_braces() {
        let blocks = vec![
            sql_server("sql", "admin", &[]).render(),
            log_analytics_workspace("law", &[]).render(),
        ];
        for hcl in &blocks {
            let open = hcl.chars().filter(|&c| c == '{').count();
            let close = hcl.chars().filter(|&c| c == '}').count();
            assert_eq!(open, close, "Unbalanced braces in: {hcl}");
        }
    }
}
