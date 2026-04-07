use super::*;
use pf_types::resource::Misconfiguration;
use std::collections::HashMap;

fn make_plan() -> ResourcePlan {
    let mut plan = ResourcePlan::new("CWE-532");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::ResourceGroup,
        name: "rg-killchain-cwe532".into(),
        configuration: HashMap::from([("location".into(), serde_json::json!("eastus"))]),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    plan.add_resource(Resource {
        resource_type: AzureResourceType::KeyVault,
        name: "kv-cwe532-vulnerable".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![Misconfiguration {
            name: "overly_permissive_access".into(),
            description: "overly permissive access".into(),
            setting: "access_policy".into(),
            vulnerable_value: serde_json::json!({"permissions": "all"}),
            secure_value: serde_json::json!({"permissions": "minimal"}),
            cwe_ids: vec!["CWE-532".into()],
        }],
        depends_on: vec!["rg-killchain-cwe532".into()],
    });
    plan
}

#[test]
fn test_generate_basic_template() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.main_tf.contains("azurerm_resource_group"));
    assert!(template.main_tf.contains("azurerm_key_vault"));
}

#[test]
fn test_generated_hcl_syntax() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    let open = template.main_tf.chars().filter(|&c| c == '{').count();
    let close = template.main_tf.chars().filter(|&c| c == '}').count();
    assert_eq!(open, close, "Unbalanced braces in main_tf");
}

#[test]
fn test_variables_tf_generated() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.variables_tf.contains("variable \"location\""));
    assert!(template.variables_tf.contains("variable \"weakness_id\""));
}

#[test]
fn test_outputs_tf_generated() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.outputs_tf.contains("output \"resource_group_id\""));
    assert!(template.outputs_tf.contains("output \"key_vault_uri\""));
}

#[test]
fn test_misconfig_appears_in_output() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(template.main_tf.contains("INTENTIONAL MISCONFIGURATION"));
    assert!(template.main_tf.contains("\"Purge\""));
}

#[test]
fn test_full_template_example_format() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(
        template
            .main_tf
            .contains("resource \"azurerm_resource_group\" \"killchain\"")
    );
    assert!(template.main_tf.contains("name = \"rg-killchain-cwe532\""));
    assert!(
        template
            .main_tf
            .contains("resource \"azurerm_key_vault\" \"vulnerable\"")
    );
}

#[test]
fn test_storage_account_plan() {
    let mut plan = ResourcePlan::new("CWE-200");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::ResourceGroup,
        name: "rg-test".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    plan.add_resource(Resource {
        resource_type: AzureResourceType::StorageAccount,
        name: "stvulnerable".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![Misconfiguration {
            name: "public_blob".into(),
            description: "public blob access".into(),
            setting: "public_access".into(),
            vulnerable_value: serde_json::json!(true),
            secure_value: serde_json::json!(false),
            cwe_ids: vec!["CWE-200".into()],
        }],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    assert!(
        template
            .main_tf
            .contains("allow_nested_items_to_be_public = true")
    );
    assert!(template.outputs_tf.contains("storage_account_id"));
}

#[test]
fn test_identity_plan_gets_azuread_provider() {
    let mut plan = ResourcePlan::new("CWE-266");
    plan.add_resource(Resource {
        resource_type: AzureResourceType::ResourceGroup,
        name: "rg-test".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    plan.add_resource(Resource {
        resource_type: AzureResourceType::EntraIdGroup,
        name: "test-group".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    });
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    let providers = template
        .tfvars
        .get("providers_tf")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        providers.contains("azuread"),
        "Identity plan should include azuread provider"
    );
}

#[test]
fn test_non_identity_plan_no_azuread_provider() {
    let plan = make_plan();
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);
    let providers = template
        .tfvars
        .get("providers_tf")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        !providers.contains("azuread"),
        "Non-identity plan should not include azuread provider"
    );
}
