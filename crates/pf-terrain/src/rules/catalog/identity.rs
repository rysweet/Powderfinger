use pf_types::resource::AzureResourceType;

use super::super::{TerrainRule, mc, res, rg};

pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        "CWE-863" => Some(cwe_863()),
        "CWE-266" => Some(cwe_266()),
        "CWE-285" => Some(cwe_285()),
        "CWE-250" => Some(cwe_250()),
        "CWE-639" => Some(cwe_639()),
        _ => None,
    }
}

/// CWE-863: Incorrect Authorization — PIM eligible role abuse
fn cwe_863() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-863".into(),
        description: "PIM eligible role activation without sufficient controls".into(),
        resources: vec![
            rg("cwe863"),
            res(
                AzureResourceType::EntraIdUser,
                "user-cwe863",
                &["rg-863"],
                vec![("display_name", serde_json::json!("attacker-user"))],
                vec![],
            ),
            res(
                AzureResourceType::EntraIdDirectoryRole,
                "role-cwe863",
                &["rg-863"],
                vec![(
                    "role_name",
                    serde_json::json!("Privileged Role Administrator"),
                )],
                vec![],
            ),
            res(
                AzureResourceType::PimRoleAssignment,
                "pim-cwe863",
                &["user-cwe863", "role-cwe863"],
                vec![
                    ("assignment_type", serde_json::json!("eligible")),
                    ("duration", serde_json::json!("PT8H")),
                ],
                vec![mc(
                    "no_mfa_pim",
                    "PIM activation does not require MFA or approval",
                    "activation_rules.require_mfa",
                    serde_json::json!(false),
                    serde_json::json!(true),
                    "CWE-863",
                )],
            ),
            res(
                AzureResourceType::RoleAssignment,
                "ra-cwe863",
                &["user-cwe863"],
                vec![("role", serde_json::json!("Contributor"))],
                vec![mc(
                    "scoped_role_bypass",
                    "Scoped role grants broader access via nested group",
                    "scope",
                    serde_json::json!("/"),
                    serde_json::json!("/subscriptions/{id}/resourceGroups/{rg}"),
                    "CWE-863",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "PIM eligible role activates without MFA or approval".into(),
            "Scoped role assignment grants broader access than intended".into(),
        ],
    }
}

/// CWE-266: Incorrect Privilege Assignment — group role assignment to Key Vault
fn cwe_266() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-266".into(),
        description: "Security group membership grants transitive Key Vault access".into(),
        resources: vec![
            rg("cwe266"),
            res(
                AzureResourceType::EntraIdGroup,
                "group-cwe266",
                &["rg-266"],
                vec![
                    ("display_name", serde_json::json!("kv-admins")),
                    ("security_enabled", serde_json::json!(true)),
                ],
                vec![mc(
                    "open_membership",
                    "Group allows self-service join or has broad membership",
                    "membership_rule",
                    serde_json::json!("dynamic_all_users"),
                    serde_json::json!("static_explicit"),
                    "CWE-266",
                )],
            ),
            res(
                AzureResourceType::EntraIdUser,
                "user-cwe266",
                &["rg-266"],
                vec![("display_name", serde_json::json!("low-priv-user"))],
                vec![],
            ),
            res(
                AzureResourceType::KeyVault,
                "kv-cwe266",
                &["rg-266"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::AccessPolicy,
                "ap-cwe266",
                &["kv-cwe266", "group-cwe266"],
                vec![
                    (
                        "object_id",
                        serde_json::json!("azuread_group.group-cwe266.id"),
                    ),
                    (
                        "permissions",
                        serde_json::json!({"secrets": ["get", "list", "set", "delete"]}),
                    ),
                ],
                vec![mc(
                    "group_full_kv_access",
                    "Group granted full secret permissions on Key Vault",
                    "permissions.secrets",
                    serde_json::json!(["get", "list", "set", "delete"]),
                    serde_json::json!(["get"]),
                    "CWE-266",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Security group with broad membership grants full Key Vault secret access".into(),
        ],
    }
}

/// CWE-285: Improper Authorization — Logic App contributor access abuse
fn cwe_285() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-285".into(),
        description: "Logic App contributor can modify workflows to exfiltrate data".into(),
        resources: vec![
            rg("cwe285"),
            res(
                AzureResourceType::EntraIdUser,
                "user-cwe285",
                &["rg-285"],
                vec![("display_name", serde_json::json!("logic-app-contributor"))],
                vec![],
            ),
            res(
                AzureResourceType::LogicApp,
                "la-cwe285",
                &["rg-285"],
                vec![
                    ("state", serde_json::json!("Enabled")),
                    ("trigger_type", serde_json::json!("Recurrence")),
                ],
                vec![mc(
                    "no_run_history_restriction",
                    "Logic App run history exposes sensitive connector data",
                    "access_control.contents.allowed_caller_ip_addresses",
                    serde_json::json!("any"),
                    serde_json::json!(["10.0.0.0/8"]),
                    "CWE-285",
                )],
            ),
            res(
                AzureResourceType::ManagedIdentity,
                "mi-cwe285",
                &["rg-285"],
                vec![],
                vec![],
            ),
            res(
                AzureResourceType::RoleAssignment,
                "ra-cwe285",
                &["user-cwe285", "la-cwe285"],
                vec![("role", serde_json::json!("Logic App Contributor"))],
                vec![mc(
                    "contributor_broad_scope",
                    "Contributor role allows workflow modification and secret access",
                    "role_definition",
                    serde_json::json!("Logic App Contributor"),
                    serde_json::json!("Logic App Operator"),
                    "CWE-285",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "Logic App Contributor can modify workflows to exfiltrate data via connectors".into(),
        ],
    }
}

/// CWE-250: Execution with Unnecessary Privileges — app reg with excessive API permissions
fn cwe_250() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-250".into(),
        description: "App registration granted excessive API permissions (Mail.ReadWrite)".into(),
        resources: vec![
            rg("cwe250"),
            res(
                AzureResourceType::AppRegistration,
                "app-cwe250",
                &["rg-250"],
                vec![("display_name", serde_json::json!("overprivileged-app"))],
                vec![mc(
                    "excessive_api_perms",
                    "App granted Mail.ReadWrite.All instead of Mail.Read",
                    "api_permissions",
                    serde_json::json!("Mail.ReadWrite.All"),
                    serde_json::json!("Mail.Read"),
                    "CWE-250",
                )],
            ),
            res(
                AzureResourceType::EntraIdUser,
                "user-cwe250",
                &["rg-250"],
                vec![("display_name", serde_json::json!("app-owner"))],
                vec![],
            ),
        ],
        misconfig_descriptions: vec![
            "App registration granted excessive Microsoft Graph permissions".into(),
        ],
    }
}

/// CWE-639: Authorization Bypass Through User-Controlled Key — group ownership takeover
fn cwe_639() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-639".into(),
        description: "Group ownership grants ability to add members and modify roles".into(),
        resources: vec![
            rg("cwe639"),
            res(
                AzureResourceType::EntraIdGroup,
                "group-cwe639",
                &["rg-639"],
                vec![("display_name", serde_json::json!("privileged-group"))],
                vec![mc(
                    "user_controlled_ownership",
                    "Compromised user is owner of security group",
                    "owners",
                    serde_json::json!(["attacker-user"]),
                    serde_json::json!(["admin-only"]),
                    "CWE-639",
                )],
            ),
            res(
                AzureResourceType::EntraIdUser,
                "user-cwe639",
                &["rg-639"],
                vec![("display_name", serde_json::json!("compromised-owner"))],
                vec![],
            ),
            res(
                AzureResourceType::RoleAssignment,
                "ra-cwe639",
                &["group-cwe639"],
                vec![("role", serde_json::json!("Contributor"))],
                vec![],
            ),
        ],
        misconfig_descriptions: vec![
            "Group ownership allows member injection and transitive privilege escalation".into(),
        ],
    }
}
