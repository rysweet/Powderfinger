//! Azure resource template functions that return HCL blocks with optional misconfigurations.

use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

pub(crate) fn has_misconfig<'a>(
    misconfigs: &'a [Misconfiguration],
    setting: &str,
) -> Option<&'a Misconfiguration> {
    misconfigs.iter().find(|m| m.setting == setting)
}

pub(crate) fn misconfig_comment(mc: &Misconfiguration) -> String {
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
        // Disabled for repeatable test deployments (allows KV purge after destroy)
        block = block.attr_bool("purge_protection_enabled", false);
    }

    if let Some(mc) = has_misconfig(misconfigs, "soft_delete") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_int("soft_delete_retention_days", 7);
    } else {
        block = block.attr_int("soft_delete_retention_days", 90);
    }

    if let Some(mc) = has_misconfig(misconfigs, "network_acls") {
        block = block.block(
            HclBlock::nested("network_acls")
                .comment(&misconfig_comment(mc))
                .attr_str("default_action", "Allow")
                .attr_str("bypass", "None"),
        );
    } else {
        block = block.block(
            HclBlock::nested("network_acls")
                .attr_str("default_action", "Deny")
                .attr_str("bypass", "AzureServices"),
        );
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

    if let Some(mc) = has_misconfig(misconfigs, "detailed_errors") {
        block = block.block(
            HclBlock::nested("logs")
                .comment(&misconfig_comment(mc))
                .attr_bool("detailed_error_messages", true)
                .attr_bool("failed_request_tracing", true),
        );
    }

    if let Some(mc) = has_misconfig(misconfigs, "auth_settings") {
        block = block.block(
            HclBlock::nested("auth_settings")
                .comment(&misconfig_comment(mc))
                .attr_bool("enabled", false),
        );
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
    storage_name_ref: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let sa_ref = if storage_name_ref.is_empty() {
        "azurerm_storage_account.funcstore.name"
    } else {
        storage_name_ref
    };
    let ak_ref = if storage_name_ref.is_empty() {
        "azurerm_storage_account.funcstore.primary_access_key".to_string()
    } else if sa_ref.ends_with(".name") {
        sa_ref.replace(".name", ".primary_access_key")
    } else {
        format!("{sa_ref}.primary_access_key")
    };
    let mut block = HclBlock::resource("azurerm_linux_function_app", "vulnerable")
        .attr_str("name", name)
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("service_plan_id", plan_ref)
        .attr_ref("storage_account_name", sa_ref)
        .attr_ref("storage_account_access_key", &ak_ref);

    if let Some(mc) = has_misconfig(misconfigs, "https_only") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("https_only", false);
    } else {
        block = block.attr_bool("https_only", true);
    }

    block.block(HclBlock::nested("site_config"))
}

/// Storage account for function app backing store.
pub fn function_store() -> HclBlock {
    HclBlock::resource("azurerm_storage_account", "funcstore")
        .attr_str("name", "pffuncstore")
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_str("account_tier", "Standard")
        .attr_str("account_replication_type", "LRS")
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
        // Policy-compliant: don't set allow_nested_items_to_be_public=true
        // (blocked by Azure Policy). Instead demonstrate vulnerability via
        // open network rules + weak TLS + shared key access.
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("allow_nested_items_to_be_public", false)
            .attr_bool("public_network_access_enabled", true)
            .attr_bool("shared_access_key_enabled", true)
            .attr_str("min_tls_version", "TLS1_0");
    } else {
        block = block
            .attr_bool("allow_nested_items_to_be_public", false)
            .attr_bool("public_network_access_enabled", false);
    }

    if let Some(mc) = has_misconfig(misconfigs, "https_traffic") {
        block = block
            .comment(&misconfig_comment(mc))
            .attr_bool("https_traffic_only_enabled", false);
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
        assert!(hcl.contains("purge_protection_enabled = false"));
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
        assert!(hcl.contains("min_tls_version = \"TLS1_0\""));
        assert!(hcl.contains("shared_access_key_enabled = true"));
        assert!(hcl.contains("default_action = \"Allow\""));
    }

    #[test]
    fn test_web_app_no_https() {
        let hcl = web_app("app", "plan.id", &[test_misconfig("https_only")]).render();
        assert!(hcl.contains("https_only = false"));
    }

    #[test]
    fn test_all_blocks_have_balanced_braces() {
        let blocks = vec![
            resource_group("rg", "eastus").render(),
            key_vault("kv", "standard", &[test_misconfig("access_policy")]).render(),
            storage_account("st", "Standard", "StorageV2", &[]).render(),
            web_app("app", "plan.id", &[]).render(),
        ];
        for hcl in &blocks {
            let open = hcl.chars().filter(|&c| c == '{').count();
            let close = hcl.chars().filter(|&c| c == '}').count();
            assert_eq!(open, close, "Unbalanced braces in: {hcl}");
        }
    }
}
