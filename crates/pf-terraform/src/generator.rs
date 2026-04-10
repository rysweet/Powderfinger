use pf_types::resource::{AzureResourceType, Resource, ResourcePlan};
use pf_types::terraform::TerraformTemplate;

use crate::hcl::{HclBlock, HclValue};
use crate::{
    azure_identity_resources, azure_resources, azure_resources_ext, azure_resources_infra, hcl,
    providers,
};

/// Generates Terraform HCL from resource plans.
#[derive(Debug, Clone)]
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
    #[tracing::instrument(skip_all, fields(cwe_id = %plan.weakness_id, resource_count = plan.resources.len()))]
    pub fn generate(&self, plan: &ResourcePlan) -> TerraformTemplate {
        tracing::info!("Generating terraform template");
        let main_blocks = self.build_main_blocks(plan);
        let main_tf = hcl::render_blocks(&main_blocks);

        let variables_tf = self.build_variables(plan);
        let outputs_tf = self.build_outputs(plan);
        let providers_tf = if self.plan_needs_identity(plan) {
            providers::providers_tf_with_identity(&self.azurerm_version)
        } else {
            providers::providers_tf(&self.azurerm_version)
        };

        TerraformTemplate::new(main_tf)
            .with_variables(variables_tf)
            .with_outputs(outputs_tf)
            .with_providers(providers_tf)
    }

    /// Returns true if any resource in the plan requires the azuread provider.
    fn plan_needs_identity(&self, plan: &ResourcePlan) -> bool {
        use AzureResourceType::*;
        plan.resources.iter().any(|r| {
            matches!(
                r.resource_type,
                EntraIdUser
                    | EntraIdGroup
                    | AppRegistration
                    | EntraIdDirectoryRole
                    | PimRoleAssignment
                    | AccessPolicy
                    | ExchangeOnlineMailbox
            )
        })
    }

    fn build_main_blocks(&self, plan: &ResourcePlan) -> Vec<HclBlock> {
        let mut blocks = Vec::new();
        blocks.push(providers::random_string("suffix", 6));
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
            let mut hcl_blocks = self.resource_to_hcl(resource);
            blocks.append(&mut hcl_blocks);
        }
        blocks
    }

    fn resource_to_hcl(&self, resource: &Resource) -> Vec<HclBlock> {
        let mc = &resource.intentional_misconfigs;
        let cfg = &resource.configuration;
        let name = &resource.name;

        match resource.resource_type {
            AzureResourceType::ResourceGroup => {
                let location = cfg_str(cfg, "location", "eastus");
                vec![azure_resources::resource_group(name, &location)]
            }
            AzureResourceType::KeyVault => {
                let sku = cfg_str(cfg, "sku_name", "standard");
                vec![azure_resources::key_vault(name, &sku, mc)]
            }
            AzureResourceType::WebApp => {
                let plan_ref = cfg_str(cfg, "service_plan_id", "azurerm_service_plan.plan.id");
                let mut b = azure_resources::web_app(name, &plan_ref, mc);
                b = b.attr(
                    "depends_on",
                    HclValue::List(vec![HclValue::Reference(
                        "azurerm_service_plan.plan".into(),
                    )]),
                );
                vec![b]
            }
            AzureResourceType::FunctionApp => {
                let plan_ref = cfg_str(cfg, "service_plan_id", "azurerm_service_plan.plan.id");
                let storage_ref = cfg_str(
                    cfg,
                    "storage_account_name",
                    "azurerm_storage_account.funcstore.name",
                );
                let mut b = azure_resources::function_app(name, &plan_ref, &storage_ref, mc);
                b = b.attr(
                    "depends_on",
                    HclValue::List(vec![HclValue::Reference(
                        "azurerm_service_plan.plan".into(),
                    )]),
                );
                vec![b]
            }
            AzureResourceType::StorageAccount => {
                let tier = cfg_str(cfg, "account_tier", "Standard");
                let kind = cfg_str(cfg, "account_kind", "StorageV2");
                vec![azure_resources::storage_account(name, &tier, &kind, mc)]
            }
            AzureResourceType::SqlDatabase => {
                let admin = cfg_str(cfg, "administrator_login", "sqladmin");
                let db_name = cfg_str(cfg, "database_name", &format!("db-{name}"));
                let server = azure_resources_ext::sql_server(name, &admin, mc);
                let db =
                    azure_resources_ext::sql_database(&db_name, "azurerm_mssql_server.vulnerable");
                vec![server, db]
            }
            AzureResourceType::LogAnalytics => {
                vec![azure_resources_ext::log_analytics_workspace(name, mc)]
            }
            AzureResourceType::VirtualNetwork => {
                let space = cfg_str(cfg, "address_space", "10.0.0.0/16");
                vec![azure_resources_ext::virtual_network(name, &[&space])]
            }
            AzureResourceType::Subnet => {
                let vnet = cfg_str(
                    cfg,
                    "virtual_network_name",
                    "azurerm_virtual_network.killchain",
                );
                let prefix = cfg_str(cfg, "address_prefix", "10.0.1.0/24");
                vec![azure_resources_ext::subnet(name, &vnet, &[&prefix])]
            }
            AzureResourceType::ManagedIdentity => vec![azure_resources_ext::managed_identity(name)],
            AzureResourceType::RoleAssignment => {
                let scope = cfg_str(cfg, "scope", "azurerm_resource_group.killchain.id");
                let role = cfg_str(cfg, "role_definition_name", "Reader");
                let principal = cfg_str(
                    cfg,
                    "principal_id",
                    "azurerm_user_assigned_identity.killchain.principal_id",
                );
                vec![azure_resources_ext::role_assignment(
                    &scope, &role, &principal, mc,
                )]
            }
            AzureResourceType::EntraIdUser => {
                let upn = cfg_str(cfg, "user_principal_name", &format!("{name}@contoso.com"));
                let display = cfg_str(cfg, "display_name", name);
                vec![azure_identity_resources::entra_user(name, &display, &upn)]
            }
            AzureResourceType::EntraIdGroup => {
                let display = cfg_str(cfg, "display_name", name);
                vec![azure_identity_resources::entra_group(name, &display)]
            }
            AzureResourceType::AppRegistration => {
                let display = cfg_str(cfg, "display_name", name);
                vec![azure_identity_resources::app_registration(
                    name, &display, mc,
                )]
            }
            AzureResourceType::EntraIdDirectoryRole => {
                let role = cfg_str(
                    cfg,
                    "role_template_id",
                    "62e90394-69f5-4237-9190-012177145e10",
                );
                let principal = cfg_str(cfg, "principal_object_id", "azuread_user.vulnerable.id");
                vec![azure_identity_resources::directory_role_assignment(
                    name, &principal, &role, mc,
                )]
            }
            AzureResourceType::ExchangeOnlineMailbox => {
                let mailbox_upn = cfg_str(cfg, "mailbox_upn", "target@contoso.com");
                let delegate_upn = cfg_str(cfg, "delegate_upn", "attacker@contoso.com");
                vec![azure_identity_resources::mailbox_delegation(
                    name,
                    &mailbox_upn,
                    &delegate_upn,
                )]
            }
            AzureResourceType::LogicApp => vec![azure_identity_resources::logic_app(name, mc)],
            AzureResourceType::PimRoleAssignment => {
                let principal = cfg_str(cfg, "principal_id", "azuread_user.vulnerable.id");
                let role_def = cfg_str(cfg, "role_definition_id", "");
                vec![azure_identity_resources::pim_eligible_role(
                    name, &principal, &role_def,
                )]
            }
            AzureResourceType::AccessPolicy => {
                let kv_id = cfg_str(cfg, "key_vault_id", "azurerm_key_vault.vulnerable.id");
                let obj_id = cfg_str(cfg, "object_id", "azuread_user.vulnerable.id");
                vec![azure_identity_resources::key_vault_access_policy(
                    name, &kv_id, &obj_id, mc,
                )]
            }
            AzureResourceType::ApiManagement => {
                vec![azure_resources_ext::api_management(name, mc)]
            }
            AzureResourceType::BlobContainer => {
                let storage_ref = cfg_str(
                    cfg,
                    "storage_account_ref",
                    "azurerm_storage_account.vulnerable",
                );
                vec![azure_resources_ext::blob_container(name, &storage_ref, mc)]
            }
            AzureResourceType::CosmosDb => {
                vec![azure_resources_infra::cosmos_db(name, mc)]
            }
            AzureResourceType::VirtualMachine => {
                vec![azure_resources_infra::virtual_machine(name, mc)]
            }
            AzureResourceType::ContainerInstance => {
                vec![azure_resources_infra::container_instance(name, mc)]
            }
            AzureResourceType::ServiceBus => {
                vec![azure_resources_infra::service_bus(name, mc)]
            }
            AzureResourceType::EventHub => {
                vec![azure_resources_infra::event_hub(name, mc)]
            }
            AzureResourceType::AppInsights => {
                vec![azure_resources_infra::app_insights(name, mc)]
            }
            AzureResourceType::ServicePrincipal => {
                azure_resources_infra::service_principal_with_app(name, mc)
            }
            AzureResourceType::NetworkSecurityGroup => {
                vec![azure_resources_infra::network_security_group(name, mc)]
            }
            AzureResourceType::RedisCache => {
                vec![azure_resources_infra::redis_cache(name, mc)]
            }
            AzureResourceType::ContainerRegistry => {
                vec![azure_resources_infra::container_registry(name, mc)]
            }
            AzureResourceType::KubernetesCluster => {
                vec![azure_resources_infra::kubernetes_cluster(name, mc)]
            }
            AzureResourceType::PrivateEndpoint => {
                let target = cfg_str(cfg, "target_resource_id", "azurerm_key_vault.vulnerable.id");
                let sub = cfg_str(cfg, "subresource_name", "vault");
                vec![azure_resources_infra::private_endpoint(name, &target, &sub)]
            }
            AzureResourceType::AppServicePlan => {
                let sku = cfg_str(cfg, "sku_name", "B1");
                vec![azure_resources_infra::app_service_plan(name, &sku)]
            }
            AzureResourceType::DiagnosticSetting => {
                let target = cfg_str(cfg, "target_resource_id", "azurerm_key_vault.vulnerable.id");
                vec![azure_resources_infra::diagnostic_setting(name, &target)]
            }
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

        // Add password variables for Entra ID users (no default — must be provided).
        for r in &plan.resources {
            if r.resource_type == AzureResourceType::EntraIdUser {
                blocks.push(
                    HclBlock::variable(&format!("{}_password", r.name))
                        .attr_ref("type", "string")
                        .attr_bool("sensitive", true)
                        .attr_str("description", &format!("Password for {}", r.name)),
                );
            }
        }

        hcl::render_blocks(&blocks)
    }

    fn build_outputs(&self, plan: &ResourcePlan) -> String {
        let mut blocks = Vec::new();
        let has = |t: AzureResourceType| plan.resources.iter().any(|r| r.resource_type == t);

        if has(AzureResourceType::ResourceGroup) {
            blocks.push(
                HclBlock::output("resource_group_name")
                    .attr_ref("value", "azurerm_resource_group.killchain.name"),
            );
            blocks.push(
                HclBlock::output("resource_group_id")
                    .attr_ref("value", "azurerm_resource_group.killchain.id"),
            );
        }
        if has(AzureResourceType::KeyVault) {
            blocks.push(
                HclBlock::output("keyvault_uri")
                    .attr_ref("value", "azurerm_key_vault.vulnerable.vault_uri"),
            );
        }
        if has(AzureResourceType::StorageAccount) {
            blocks.push(
                HclBlock::output("storage_account_name")
                    .attr_ref("value", "azurerm_storage_account.vulnerable.name"),
            );
            blocks.push(
                HclBlock::output("storage_account_id")
                    .attr_ref("value", "azurerm_storage_account.vulnerable.id"),
            );
        }
        if has(AzureResourceType::WebApp) {
            blocks.push(HclBlock::output("webapp_url").attr_interpolated(
                "value",
                "https://${azurerm_linux_web_app.vulnerable.default_hostname}",
            ));
        }
        if has(AzureResourceType::SqlDatabase) {
            blocks.push(HclBlock::output("sql_server_fqdn").attr_ref(
                "value",
                "azurerm_mssql_server.vulnerable.fully_qualified_domain_name",
            ));
        }
        if has(AzureResourceType::FunctionApp) {
            blocks.push(HclBlock::output("function_app_url").attr_interpolated(
                "value",
                "https://${azurerm_linux_function_app.vulnerable.default_hostname}",
            ));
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
#[path = "generator_tests.rs"]
mod tests;
