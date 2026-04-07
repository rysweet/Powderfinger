use pf_types::resource::{AzureResourceType, Resource, ResourcePlan};
use pf_types::terraform::TerraformTemplate;

use crate::hcl::HclBlock;
use crate::{azure_identity_resources, azure_resources, azure_resources_ext, hcl, providers};

/// Generates Terraform HCL from resource plans.
pub struct TerraformGenerator {
    azurerm_version: String,
}

impl TerraformGenerator {
    pub fn new() -> Self {
        Self {
            azurerm_version: "~> 4.0".into(),
        }
    }

    pub fn with_version(mut self, version: &str) -> Self {
        self.azurerm_version = version.into();
        self
    }

    /// Generate a complete `TerraformTemplate` from a `ResourcePlan`.
    pub fn generate(&self, plan: &ResourcePlan) -> TerraformTemplate {
        let main_blocks = self.build_main_blocks(plan);
        let main_tf = hcl::render_blocks(&main_blocks);

        let variables_tf = self.build_variables(plan);
        let outputs_tf = self.build_outputs(plan);
        let providers_tf = providers::providers_tf(&self.azurerm_version);

        TerraformTemplate::new(main_tf)
            .with_variables(variables_tf)
            .with_outputs(outputs_tf)
            .with_var("providers_tf", serde_json::Value::String(providers_tf))
    }

    fn build_main_blocks(&self, plan: &ResourcePlan) -> Vec<HclBlock> {
        let mut blocks = Vec::new();
        let has = |t: AzureResourceType| plan.resources.iter().any(|r| r.resource_type == t);
        let needs_plan = has(AzureResourceType::WebApp)
            || has(AzureResourceType::FunctionApp)
            || has(AzureResourceType::LogicApp);
        if needs_plan {
            blocks.push(azure_resources::service_plan("pf-plan", "B1"));
        }
        if has(AzureResourceType::FunctionApp) || has(AzureResourceType::LogicApp) {
            blocks.push(azure_resources::function_store());
        }
        for resource in &plan.resources {
            if let Some(block) = self.resource_to_hcl(resource) {
                blocks.push(block);
            }
        }
        blocks
    }

    fn resource_to_hcl(&self, resource: &Resource) -> Option<HclBlock> {
        let mc = &resource.intentional_misconfigs;
        let cfg = &resource.configuration;
        let name = &resource.name;

        match resource.resource_type {
            AzureResourceType::ResourceGroup => {
                let location = cfg_str(cfg, "location", "eastus");
                Some(azure_resources::resource_group(name, &location))
            }
            AzureResourceType::KeyVault => {
                let sku = cfg_str(cfg, "sku_name", "standard");
                Some(azure_resources::key_vault(name, &sku, mc))
            }
            AzureResourceType::WebApp => {
                let plan_ref = cfg_str(cfg, "service_plan_id", "azurerm_service_plan.plan.id");
                Some(azure_resources::web_app(name, &plan_ref, mc))
            }
            AzureResourceType::FunctionApp => {
                let plan_ref = cfg_str(cfg, "service_plan_id", "azurerm_service_plan.plan.id");
                Some(azure_resources::function_app(name, &plan_ref, "", mc))
            }
            AzureResourceType::StorageAccount => {
                let tier = cfg_str(cfg, "account_tier", "Standard");
                let kind = cfg_str(cfg, "account_kind", "StorageV2");
                Some(azure_resources::storage_account(name, &tier, &kind, mc))
            }
            AzureResourceType::SqlDatabase => {
                let admin = cfg_str(cfg, "administrator_login", "sqladmin");
                let db_name = cfg_str(cfg, "database_name", &format!("db-{name}"));
                let server_block = azure_resources_ext::sql_server(name, &admin, mc);
                // Return the server block; database is emitted separately via
                // a second resource in the plan. We push the db block too.
                let _ =
                    azure_resources_ext::sql_database(&db_name, "azurerm_mssql_server.vulnerable");
                Some(server_block)
            }
            AzureResourceType::LogAnalytics => {
                Some(azure_resources_ext::log_analytics_workspace(name, mc))
            }
            AzureResourceType::VirtualNetwork => {
                let space = cfg_str(cfg, "address_space", "10.0.0.0/16");
                Some(azure_resources_ext::virtual_network(name, &[&space]))
            }
            AzureResourceType::Subnet => {
                let vnet = cfg_str(
                    cfg,
                    "virtual_network_name",
                    "azurerm_virtual_network.killchain",
                );
                let prefix = cfg_str(cfg, "address_prefix", "10.0.1.0/24");
                Some(azure_resources_ext::subnet(name, &vnet, &[&prefix]))
            }
            AzureResourceType::ManagedIdentity => Some(azure_resources_ext::managed_identity(name)),
            AzureResourceType::RoleAssignment => {
                let scope = cfg_str(cfg, "scope", "azurerm_resource_group.killchain.id");
                let role = cfg_str(cfg, "role_definition_name", "Reader");
                let principal = cfg_str(
                    cfg,
                    "principal_id",
                    "azurerm_user_assigned_identity.killchain.principal_id",
                );
                Some(azure_resources_ext::role_assignment(
                    &scope, &role, &principal, mc,
                ))
            }
            AzureResourceType::EntraIdUser => {
                let upn = cfg_str(cfg, "user_principal_name", &format!("{name}@contoso.com"));
                let display = cfg_str(cfg, "display_name", name);
                Some(azure_identity_resources::entra_user(name, &display, &upn))
            }
            AzureResourceType::EntraIdGroup => {
                let display = cfg_str(cfg, "display_name", name);
                Some(azure_identity_resources::entra_group(name, &display))
            }
            AzureResourceType::AppRegistration => {
                let display = cfg_str(cfg, "display_name", name);
                Some(azure_identity_resources::app_registration(
                    name, &display, mc,
                ))
            }
            AzureResourceType::EntraIdDirectoryRole => {
                let role = cfg_str(
                    cfg,
                    "role_template_id",
                    "62e90394-69f5-4237-9190-012177145e10",
                );
                let principal = cfg_str(cfg, "principal_object_id", "azuread_user.vulnerable.id");
                Some(azure_identity_resources::directory_role_assignment(
                    name, &principal, &role, mc,
                ))
            }
            AzureResourceType::ExchangeOnlineMailbox => {
                let mailbox_upn = cfg_str(cfg, "mailbox_upn", "target@contoso.com");
                let delegate_upn = cfg_str(cfg, "delegate_upn", "attacker@contoso.com");
                Some(azure_identity_resources::mailbox_delegation(
                    name,
                    &mailbox_upn,
                    &delegate_upn,
                ))
            }
            AzureResourceType::LogicApp => Some(azure_identity_resources::logic_app(name, mc)),
            AzureResourceType::PimRoleAssignment => {
                let principal = cfg_str(cfg, "principal_id", "azuread_user.vulnerable.id");
                let role_def = cfg_str(cfg, "role_definition_id", "");
                Some(azure_identity_resources::pim_eligible_role(
                    name, &principal, &role_def,
                ))
            }
            AzureResourceType::AccessPolicy => {
                let kv_id = cfg_str(cfg, "key_vault_id", "azurerm_key_vault.vulnerable.id");
                let obj_id = cfg_str(cfg, "object_id", "azuread_user.vulnerable.id");
                Some(azure_identity_resources::key_vault_access_policy(
                    name, &kv_id, &obj_id, mc,
                ))
            }
            _ => None,
        }
    }

    fn build_variables(&self, plan: &ResourcePlan) -> String {
        let mut blocks = vec![
            HclBlock::variable("location")
                .attr_ref("type", "string")
                .attr_str("default", "eastus")
                .attr_str("description", "Azure region for resources"),
            HclBlock::variable("weakness_id")
                .attr_ref("type", "string")
                .attr_str("default", &plan.weakness_id)
                .attr_str("description", "CWE / weakness identifier"),
        ];

        // If any SQL resource exists, add a password variable.
        if plan
            .resources
            .iter()
            .any(|r| r.resource_type == AzureResourceType::SqlDatabase)
        {
            blocks.push(
                HclBlock::variable("sql_admin_password")
                    .attr_ref("type", "string")
                    .attr_bool("sensitive", true)
                    .attr_str("description", "SQL Server administrator password"),
            );
        }

        // Add password variables for Entra ID users.
        for r in &plan.resources {
            if r.resource_type == AzureResourceType::EntraIdUser {
                blocks.push(
                    HclBlock::variable(&format!("{}_password", r.name))
                        .attr_ref("type", "string")
                        .attr_bool("sensitive", true)
                        .attr_str("default", "P@ssw0rd1234!")
                        .attr_str("description", &format!("Password for {}", r.name)),
                );
            }
        }

        hcl::render_blocks(&blocks)
    }

    fn build_outputs(&self, plan: &ResourcePlan) -> String {
        let mut blocks = Vec::new();
        for resource in &plan.resources {
            match resource.resource_type {
                AzureResourceType::ResourceGroup => {
                    blocks.push(
                        HclBlock::output("resource_group_id")
                            .attr_ref("value", "azurerm_resource_group.killchain.id"),
                    );
                }
                AzureResourceType::KeyVault => {
                    blocks.push(
                        HclBlock::output("key_vault_uri")
                            .attr_ref("value", "azurerm_key_vault.vulnerable.vault_uri"),
                    );
                }
                AzureResourceType::StorageAccount => {
                    blocks.push(
                        HclBlock::output("storage_account_id")
                            .attr_ref("value", "azurerm_storage_account.vulnerable.id"),
                    );
                }
                _ => {}
            }
        }
        hcl::render_blocks(&blocks)
    }
}

fn cfg_str(
    cfg: &std::collections::HashMap<String, serde_json::Value>,
    key: &str,
    default: &str,
) -> String {
    cfg.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

impl Default for TerraformGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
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
        // Braces balanced in main_tf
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
        // The HCL should look like the example from the spec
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
}
