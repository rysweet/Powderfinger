//! Azure resource template functions that return HCL blocks with optional misconfigurations.

use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

fn has_misconfig<'a>(
    misconfigs: &'a [Misconfiguration],
    setting: &str,
) -> Option<&'a Misconfiguration> {
    misconfigs.iter().find(|m| m.setting == setting)
}

fn misconfig_comment(mc: &Misconfiguration) -> String {
    format!(
        "INTENTIONAL MISCONFIGURATION ({}): {}",
        mc.cwe_ids.join(", "),
        mc.description
    )
}

pub fn resource_group(name: &str, location: &str) -> HclBlock {
    HclBlock::resource("azurerm_resource_group", "killchain")
        .attr_str("name", name)
        .attr_str("location", location)
}

pub fn key_vault(name: &str, sku: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_key_vault", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("sku_name", sku)
        .attr_ref("tenant_id", "data.azurerm_client_config.current.tenant_id");

    // Default access policy
    let mut ap = HclBlock::nested("access_policy")
        .attr_ref("tenant_id", "data.azurerm_client_config.current.tenant_id")
        .attr_ref("object_id", "data.azurerm_client_config.current.object_id");

    if let Some(mc) = has_misconfig(misconfigs, "access_policy") {
        ap = ap
            .comment(&misconfig_comment(mc))
            .attr_str_list(
                "secret_permissions",
                &["Get", "List", "Set", "Delete", "Purge"],
            )
            .attr_str_list(
                "key_permissions",
                &[
                    "Get", "List", "Create", "Delete", "Purge", "Encrypt", "Decrypt",
                ],
            );
    } else {
        ap = ap.attr_str_list("secret_permissions", &["Get", "List"]);
    }

    block = block.block(ap);

    if let Some(mc) = has_misconfig(misconfigs, "purge_protection") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("purge_protection_enabled", false);
    } else {
        block = block.attr_bool("purge_protection_enabled", true);
    }

    if let Some(mc) = has_misconfig(misconfigs, "soft_delete") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_int("soft_delete_retention_days", 7);
    } else {
        block = block.attr_int("soft_delete_retention_days", 90);
    }

    block
}

pub fn web_app(name: &str, plan_ref: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_linux_web_app", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("service_plan_id", plan_ref);

    let mut site_config = HclBlock::nested("site_config");

    if let Some(mc) = has_misconfig(misconfigs, "https_only") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("https_only", false);
    } else {
        block = block.attr_bool("https_only", true);
    }

    if let Some(mc) = has_misconfig(misconfigs, "minimum_tls") {
        site_config = site_config
            .comment(&misconfig_comment(mc))
            .attr_str("minimum_tls_version", "1.0");
    } else {
        site_config = site_config.attr_str("minimum_tls_version", "1.2");
    }

    if let Some(mc) = has_misconfig(misconfigs, "remote_debugging") {
        site_config = site_config
            .comment(&misconfig_comment(mc))
            .attr_bool("remote_debugging_enabled", true);
    }

    block.block(site_config)
}

/// Service plan used by web apps and function apps.
pub fn service_plan(name: &str, sku: &str) -> HclBlock {
    HclBlock::resource("azurerm_service_plan", "plan")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("os_type", "Linux")
        .attr_str("sku_name", sku)
}

pub fn function_app(
    name: &str,
    plan_ref: &str,
    storage_ref: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_linux_function_app", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("service_plan_id", plan_ref)
        .attr_ref("storage_account_name", storage_ref)
        .attr_ref(
            "storage_account_access_key",
            &format!("{storage_ref}.primary_access_key"),
        );

    if let Some(mc) = has_misconfig(misconfigs, "https_only") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("https_only", false);
    } else {
        block = block.attr_bool("https_only", true);
    }

    block.block(HclBlock::nested("site_config"))
}

pub fn storage_account(
    name: &str,
    tier: &str,
    kind: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_storage_account", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("account_tier", tier)
        .attr_str("account_replication_type", "LRS")
        .attr_str("account_kind", kind);

    if let Some(mc) = has_misconfig(misconfigs, "public_access") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("allow_nested_items_to_be_public", true)
            .attr_bool("public_network_access_enabled", true);
    } else {
        block = block
            .attr_bool("allow_nested_items_to_be_public", false)
            .attr_bool("public_network_access_enabled", false);
    }

    if let Some(mc) = has_misconfig(misconfigs, "https_traffic") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("enable_https_traffic_only", false);
    } else {
        block = block.attr_bool("enable_https_traffic_only", true);
    }

    if let Some(mc) = has_misconfig(misconfigs, "network_rules") {
        block = block.block(
            HclBlock::nested("network_rules")
                .comment(&misconfig_comment(mc))
                .attr_str("default_action", "Allow"),
        );
    } else {
        block = block.block(HclBlock::nested("network_rules").attr_str("default_action", "Deny"));
    }

    block
}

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

    if let Some(mc) = has_misconfig(misconfigs, "retention_days") {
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
    fn test_resource_group_block() {
        let hcl = resource_group("rg-killchain", "eastus").render();
        assert!(hcl.contains("resource \"azurerm_resource_group\" \"killchain\""));
        assert!(hcl.contains("name = \"rg-killchain\""));
    }

    #[test]
    fn test_key_vault_secure_and_misconfigured() {
        let hcl = key_vault("kv-test", "standard", &[]).render();
        assert!(hcl.contains("purge_protection_enabled = true"));
        assert!(hcl.contains("[\"Get\", \"List\"]"));

        let mc_hcl = key_vault("kv-v", "standard", &[test_misconfig("access_policy")]).render();
        assert!(mc_hcl.contains("INTENTIONAL MISCONFIGURATION"));
        assert!(mc_hcl.contains("\"Purge\""));
    }

    #[test]
    fn test_storage_account_misconfigured() {
        let mcs = vec![
            test_misconfig("public_access"),
            test_misconfig("network_rules"),
        ];
        let hcl = storage_account("st", "Standard", "StorageV2", &mcs).render();
        assert!(hcl.contains("allow_nested_items_to_be_public = true"));
        assert!(hcl.contains("default_action = \"Allow\""));
    }

    #[test]
    fn test_sql_server_weak_password() {
        let hcl = sql_server("sql", "sqladmin", &[test_misconfig("admin_password")]).render();
        assert!(hcl.contains("P@ssw0rd123!"));
    }

    #[test]
    fn test_web_app_no_https() {
        let hcl = web_app("app", "plan.id", &[test_misconfig("https_only")]).render();
        assert!(hcl.contains("https_only = false"));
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
    fn test_all_blocks_have_balanced_braces() {
        let blocks = vec![
            resource_group("rg", "eastus").render(),
            key_vault("kv", "standard", &[test_misconfig("access_policy")]).render(),
            storage_account("st", "Standard", "StorageV2", &[]).render(),
            sql_server("sql", "admin", &[]).render(),
            web_app("app", "plan.id", &[]).render(),
            log_analytics_workspace("law", &[]).render(),
        ];
        for hcl in &blocks {
            let open = hcl.chars().filter(|&c| c == '{').count();
            let close = hcl.chars().filter(|&c| c == '}').count();
            assert_eq!(open, close, "Unbalanced braces in: {hcl}");
        }
    }
}
