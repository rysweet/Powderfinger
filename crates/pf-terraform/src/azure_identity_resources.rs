//! Azure identity and Entra ID resource templates for killchain generation.
//!
//! These HCL blocks cover resources needed for identity-based attack chains:
//! app registrations, service principals, users, groups, directory roles, and more.

use crate::azure_resources::{has_misconfig, misconfig_comment};
use crate::hcl::HclBlock;
use pf_types::resource::Misconfiguration;

/// AzureAD provider block (required for Entra ID resources).
pub fn azuread_provider() -> HclBlock {
    HclBlock::provider("azuread")
}

/// Entra ID user account.
pub fn entra_user(name: &str, display_name: &str, upn: &str) -> HclBlock {
    HclBlock::resource("azuread_user", name)
        .attr_str("display_name", display_name)
        .attr_str("user_principal_name", upn)
        .attr_ref("password", &format!("var.{name}_password"))
        .attr_bool("force_password_change", false)
}

/// Entra ID security group.
pub fn entra_group(name: &str, display_name: &str) -> HclBlock {
    HclBlock::resource("azuread_group", name)
        .attr_str("display_name", display_name)
        .attr_bool("security_enabled", true)
}

/// App registration with optional misconfigured permissions.
pub fn app_registration(
    name: &str,
    display_name: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block =
        HclBlock::resource("azuread_application", name).attr_str("display_name", display_name);

    if let Some(mc) = has_misconfig(misconfigs, "api_permissions") {
        block = block.comment(&misconfig_comment(mc));
    }
    block
}

/// App registration client secret (credential injection vector).
pub fn app_credential(name: &str, app_ref: &str) -> HclBlock {
    HclBlock::resource("azuread_application_password", name)
        .attr_ref("application_id", app_ref)
        .attr_str("display_name", "killchain-credential")
        .attr_str("end_date_relative", "8760h")
}

/// Service principal for an app registration.
pub fn service_principal(name: &str, app_ref: &str) -> HclBlock {
    HclBlock::resource("azuread_service_principal", name).attr_ref("client_id", app_ref)
}

/// Directory role assignment (e.g., Global Administrator).
pub fn directory_role_assignment(
    name: &str,
    principal_ref: &str,
    role_template_id: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block = HclBlock::resource("azuread_directory_role_assignment", name)
        .attr_ref("principal_object_id", principal_ref)
        .attr_str("role_id", role_template_id);

    if let Some(mc) = has_misconfig(misconfigs, "role_scope") {
        block = block.comment(&misconfig_comment(mc));
    }
    block
}

/// Exchange Online mailbox delegate permission (via null_resource provisioner).
pub fn mailbox_delegation(name: &str, mailbox_upn: &str, delegate_upn: &str) -> HclBlock {
    HclBlock::resource("null_resource", name).comment(&format!(
        "Exchange Online mailbox delegate: {delegate_upn} -> {mailbox_upn}"
    ))
}

/// Azure Logic App (Standard).
pub fn logic_app(name: &str, misconfigs: &[Misconfiguration]) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_logic_app_standard", name)
        .attr_str("name", name)
        .attr_ref(
            "resource_group_name",
            "azurerm_resource_group.killchain.name",
        )
        .attr_ref("location", "azurerm_resource_group.killchain.location")
        .attr_ref("app_service_plan_id", "azurerm_service_plan.plan.id")
        .attr_ref(
            "storage_account_name",
            "azurerm_storage_account.funcstore.name",
        )
        .attr_ref(
            "storage_account_access_key",
            "azurerm_storage_account.funcstore.primary_access_key",
        );

    if let Some(mc) = has_misconfig(misconfigs, "managed_identity") {
        block = block
            .comment(&misconfig_comment(mc))
            .block(HclBlock::nested("identity").attr_str("type", "SystemAssigned"));
    }
    block
}

/// PIM eligible role assignment.
pub fn pim_eligible_role(name: &str, principal_ref: &str, role_def: &str) -> HclBlock {
    HclBlock::resource("azurerm_pim_eligible_role_assignment", name)
        .attr_ref("principal_id", principal_ref)
        .attr_str("role_definition_id", role_def)
        .attr_ref("scope", "data.azurerm_subscription.current.id")
}

/// Key Vault access policy (legacy permission model).
pub fn key_vault_access_policy(
    name: &str,
    kv_ref: &str,
    principal_ref: &str,
    misconfigs: &[Misconfiguration],
) -> HclBlock {
    let mut block = HclBlock::resource("azurerm_key_vault_access_policy", name)
        .attr_ref("key_vault_id", kv_ref)
        .attr_ref("object_id", principal_ref)
        .attr_ref("tenant_id", "data.azurerm_client_config.current.tenant_id");

    if let Some(mc) = has_misconfig(misconfigs, "secret_permissions") {
        block = block.comment(&misconfig_comment(mc));
    }
    block.attr_str_list("secret_permissions", &["Get", "List"])
}

/// Group membership assignment.
pub fn group_member(name: &str, group_ref: &str, member_ref: &str) -> HclBlock {
    HclBlock::resource("azuread_group_member", name)
        .attr_ref("group_object_id", group_ref)
        .attr_ref("member_object_id", member_ref)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mc(setting: &str, desc: &str, cwe: &str) -> Misconfiguration {
        Misconfiguration {
            name: format!("test_{setting}"),
            description: desc.into(),
            setting: setting.into(),
            vulnerable_value: serde_json::json!("bad"),
            secure_value: serde_json::json!("good"),
            cwe_ids: vec![cwe.into()],
        }
    }

    #[test]
    fn test_entra_user() {
        let block = entra_user("attacker", "Attacker User", "attacker@contoso.com");
        let hcl = block.render();
        assert!(hcl.contains("azuread_user"));
        assert!(hcl.contains("attacker@contoso.com"));
    }

    #[test]
    fn test_app_registration() {
        let block = app_registration("ews_reader", "EWS Reader App", &[]);
        let hcl = block.render();
        assert!(hcl.contains("azuread_application"));
        assert!(hcl.contains("EWS Reader App"));
    }

    #[test]
    fn test_app_registration_with_misconfig() {
        let mc = test_mc("api_permissions", "Overly permissive EWS access", "CWE-732");
        let block = app_registration("ews", "EWS App", &[mc]);
        let hcl = block.render();
        assert!(hcl.contains("INTENTIONAL MISCONFIGURATION"));
    }

    #[test]
    fn test_directory_role_assignment() {
        let block = directory_role_assignment(
            "ga_assign",
            "azuread_user.attacker.id",
            "62e90394-69f5-4237-9190-012177145e10",
            &[],
        );
        let hcl = block.render();
        assert!(hcl.contains("azuread_directory_role_assignment"));
        assert!(hcl.contains("62e90394"));
    }

    #[test]
    fn test_logic_app_with_managed_identity() {
        let mc = test_mc("managed_identity", "MI with excessive KV access", "CWE-285");
        let block = logic_app("malicious_la", &[mc]);
        let hcl = block.render();
        assert!(hcl.contains("INTENTIONAL MISCONFIGURATION"));
        assert!(hcl.contains("SystemAssigned"));
    }

    #[test]
    fn test_key_vault_access_policy() {
        let mc = test_mc("secret_permissions", "Overly permissive", "CWE-266");
        let block = key_vault_access_policy(
            "kv_policy",
            "azurerm_key_vault.secrets.id",
            "azuread_user.attacker.id",
            &[mc],
        );
        let hcl = block.render();
        assert!(hcl.contains("INTENTIONAL MISCONFIGURATION"));
    }

    #[test]
    fn test_pim_eligible_role() {
        let block = pim_eligible_role(
            "pim_ga",
            "azuread_user.attacker.id",
            "Privileged Authentication Administrator",
        );
        let hcl = block.render();
        assert!(hcl.contains("pim_eligible_role_assignment"));
    }

    #[test]
    fn test_group_member() {
        let block = group_member(
            "grp_member",
            "azuread_group.kv_readers.id",
            "azuread_user.attacker.id",
        );
        let hcl = block.render();
        assert!(hcl.contains("azuread_group_member"));
    }

    #[test]
    fn test_service_principal() {
        let block = service_principal("sp_ews", "azuread_application.ews_reader.client_id");
        let hcl = block.render();
        assert!(hcl.contains("azuread_service_principal"));
    }
}
