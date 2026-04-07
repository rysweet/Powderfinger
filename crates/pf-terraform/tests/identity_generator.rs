//! Tests for identity resource generation through the TerraformGenerator.

use pf_terraform::TerraformGenerator;
use pf_types::resource::{AzureResourceType, Misconfiguration, Resource, ResourcePlan};
use std::collections::HashMap;

fn identity_plan() -> ResourcePlan {
    let mut plan = ResourcePlan::new("CWE-863");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::EntraIdUser,
        name: "attacker".into(),
        configuration: HashMap::from([
            ("display_name".into(), serde_json::json!("Attacker User")),
            (
                "user_principal_name".into(),
                serde_json::json!("attacker@contoso.com"),
            ),
        ]),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    plan.add_resource(Resource {
        resource_type: AzureResourceType::EntraIdGroup,
        name: "privgroup".into(),
        configuration: HashMap::from([(
            "display_name".into(),
            serde_json::json!("Privileged Group"),
        )]),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    plan.add_resource(Resource {
        resource_type: AzureResourceType::AppRegistration,
        name: "vulnapp".into(),
        configuration: HashMap::from([(
            "display_name".into(),
            serde_json::json!("Vulnerable App"),
        )]),
        intentional_misconfigs: vec![Misconfiguration {
            name: "excessive_perms".into(),
            description: "App has Mail.ReadWrite.All".into(),
            setting: "api_permissions".into(),
            vulnerable_value: serde_json::json!("Mail.ReadWrite.All"),
            secure_value: serde_json::json!("Mail.Read"),
            cwe_ids: vec!["CWE-250".into()],
        }],
        depends_on: vec![],
    });
    plan
}

#[test]
fn test_identity_user_generation() {
    let generator = TerraformGenerator::new();
    let template = generator.generate(&identity_plan());
    assert!(template.main_tf.contains("azuread_user"));
    assert!(template.main_tf.contains("attacker@contoso.com"));
    assert!(template.main_tf.contains("Attacker User"));
}

#[test]
fn test_identity_group_generation() {
    let generator = TerraformGenerator::new();
    let template = generator.generate(&identity_plan());
    assert!(template.main_tf.contains("azuread_group"));
    assert!(template.main_tf.contains("Privileged Group"));
    assert!(template.main_tf.contains("security_enabled"));
}

#[test]
fn test_identity_app_registration_generation() {
    let generator = TerraformGenerator::new();
    let template = generator.generate(&identity_plan());
    assert!(template.main_tf.contains("azuread_application"));
    assert!(template.main_tf.contains("Vulnerable App"));
    assert!(template.main_tf.contains("INTENTIONAL MISCONFIGURATION"));
}

#[test]
fn test_identity_directory_role() {
    let mut plan = ResourcePlan::new("CWE-863");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::EntraIdDirectoryRole,
        name: "ga-assign".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(
        template
            .main_tf
            .contains("azuread_directory_role_assignment")
    );
}

#[test]
fn test_identity_logic_app() {
    let mut plan = ResourcePlan::new("CWE-285");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::LogicApp,
        name: "vuln-la".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![Misconfiguration {
            name: "mi_abuse".into(),
            description: "Logic App MI has excessive permissions".into(),
            setting: "managed_identity".into(),
            vulnerable_value: serde_json::json!("SystemAssigned"),
            secure_value: serde_json::json!("None"),
            cwe_ids: vec!["CWE-285".into()],
        }],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.main_tf.contains("azurerm_logic_app_standard"));
    assert!(template.main_tf.contains("identity"));
}

#[test]
fn test_identity_pim_role() {
    let mut plan = ResourcePlan::new("CWE-863");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::PimRoleAssignment,
        name: "pim-test".into(),
        configuration: HashMap::from([
            (
                "principal_id".into(),
                serde_json::json!("azuread_user.a.id"),
            ),
            ("role_definition_id".into(), serde_json::json!("role-abc")),
        ]),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(
        template
            .main_tf
            .contains("azurerm_pim_eligible_role_assignment")
    );
}

#[test]
fn test_identity_access_policy() {
    let mut plan = ResourcePlan::new("CWE-266");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::AccessPolicy,
        name: "kv-policy".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.main_tf.contains("azurerm_key_vault_access_policy"));
}

#[test]
fn test_identity_mailbox_delegation() {
    let mut plan = ResourcePlan::new("CWE-862");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::ExchangeOnlineMailbox,
        name: "mbx-deleg".into(),
        configuration: HashMap::from([
            (
                "mailbox_upn".into(),
                serde_json::json!("target@contoso.com"),
            ),
            (
                "delegate_upn".into(),
                serde_json::json!("attacker@contoso.com"),
            ),
        ]),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.main_tf.contains("null_resource"));
    assert!(template.main_tf.contains("target@contoso.com"));
}

#[test]
fn test_identity_hcl_balanced_braces() {
    let generator = TerraformGenerator::new();
    let template = generator.generate(&identity_plan());
    let open = template.main_tf.chars().filter(|&c| c == '{').count();
    let close = template.main_tf.chars().filter(|&c| c == '}').count();
    assert_eq!(open, close, "Unbalanced braces in identity HCL");
}

#[test]
fn test_provider_version_override() {
    let mut plan = ResourcePlan::new("CWE-532");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::ResourceGroup,
        name: "rg-test".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let template = TerraformGenerator::new()
        .with_version("~> 3.0")
        .generate(&plan);
    let providers = template
        .tfvars
        .get("providers_tf")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(providers.contains("~> 3.0"));
}
