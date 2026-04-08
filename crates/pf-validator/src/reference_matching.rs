//! P6-2: CWE reference matching — verifies template resources match terrain rules.
//!
//! Looks up the terrain rule for a CWE, then checks that each required
//! resource type appears in the template's Terraform HCL.

use pf_catalog::CatalogEntry;
use pf_terrain::rules;
use pf_types::resource::AzureResourceType;
use serde::{Deserialize, Serialize};

/// Maps `AzureResourceType` to the terraform resource type string that
/// would appear in a `.tf` file (e.g. `azurerm_key_vault`).
fn terraform_resource_name(rt: &AzureResourceType) -> &'static str {
    match rt {
        AzureResourceType::KeyVault => "azurerm_key_vault",
        AzureResourceType::WebApp => "azurerm_linux_web_app",
        AzureResourceType::FunctionApp => "azurerm_linux_function_app",
        AzureResourceType::StorageAccount => "azurerm_storage_account",
        AzureResourceType::SqlDatabase => "azurerm_mssql_database",
        AzureResourceType::CosmosDb => "azurerm_cosmosdb_account",
        AzureResourceType::VirtualMachine => "azurerm_linux_virtual_machine",
        AzureResourceType::ContainerInstance => "azurerm_container_group",
        AzureResourceType::ServiceBus => "azurerm_servicebus_namespace",
        AzureResourceType::EventHub => "azurerm_eventhub_namespace",
        AzureResourceType::LogAnalytics => "azurerm_log_analytics_workspace",
        AzureResourceType::AppInsights => "azurerm_application_insights",
        AzureResourceType::ManagedIdentity => "azurerm_user_assigned_identity",
        AzureResourceType::ServicePrincipal => "azuread_service_principal",
        AzureResourceType::RoleAssignment => "azurerm_role_assignment",
        AzureResourceType::VirtualNetwork => "azurerm_virtual_network",
        AzureResourceType::Subnet => "azurerm_subnet",
        AzureResourceType::NetworkSecurityGroup => "azurerm_network_security_group",
        AzureResourceType::ApiManagement => "azurerm_api_management",
        AzureResourceType::RedisCache => "azurerm_redis_cache",
        AzureResourceType::ContainerRegistry => "azurerm_container_registry",
        AzureResourceType::KubernetesCluster => "azurerm_kubernetes_cluster",
        AzureResourceType::ResourceGroup => "azurerm_resource_group",
        AzureResourceType::BlobContainer => "azurerm_storage_container",
        AzureResourceType::PrivateEndpoint => "azurerm_private_endpoint",
        AzureResourceType::AppServicePlan => "azurerm_service_plan",
        AzureResourceType::DiagnosticSetting => "azurerm_monitor_diagnostic_setting",
        AzureResourceType::EntraIdUser => "azuread_user",
        AzureResourceType::EntraIdGroup => "azuread_group",
        AzureResourceType::EntraIdDirectoryRole => "azuread_directory_role",
        AzureResourceType::AppRegistration => "azuread_application",
        AzureResourceType::ExchangeOnlineMailbox => "azuread_user",
        AzureResourceType::LogicApp => "azurerm_logic_app_workflow",
        AzureResourceType::PimRoleAssignment => "azurerm_pim_eligible_role_assignment",
        AzureResourceType::AccessPolicy => "azurerm_key_vault_access_policy",
    }
}

/// Alternative terraform resource names to also match against.
fn terraform_resource_aliases(rt: &AzureResourceType) -> &'static [&'static str] {
    match rt {
        AzureResourceType::WebApp => &["azurerm_windows_web_app", "azurerm_app_service"],
        AzureResourceType::FunctionApp => &["azurerm_windows_function_app", "azurerm_function_app"],
        AzureResourceType::VirtualMachine => &["azurerm_windows_virtual_machine"],
        AzureResourceType::SqlDatabase => &["azurerm_sql_database"],
        AzureResourceType::BlobContainer => &[],
        AzureResourceType::AppServicePlan => &["azurerm_app_service_plan"],
        _ => &[],
    }
}

/// Check if a resource type appears in the template HCL text.
/// Uses word-boundary matching to avoid false positives like
/// `azurerm_key_vault` matching `azurerm_key_vault_access_policy`.
fn resource_present_in_template(rt: &AzureResourceType, tf: &str) -> bool {
    let primary = terraform_resource_name(rt);
    if contains_exact_resource(tf, primary) {
        return true;
    }
    terraform_resource_aliases(rt)
        .iter()
        .any(|alias| contains_exact_resource(tf, alias))
}

/// Word-boundary-aware check: the resource name must be bounded on BOTH sides.
/// Prefix must be a non-alphanumeric/non-underscore char (or start of string).
/// Suffix must be a non-alphanumeric/non-underscore char (or end of string).
/// This prevents `azurerm_key_vault` matching `azurerm_key_vault_secret`
/// and also prevents `fooazurerm_key_vault` from matching.
fn contains_exact_resource(tf: &str, resource_name: &str) -> bool {
    let bytes = tf.as_bytes();
    let needle = resource_name.as_bytes();
    let mut start = 0;
    while start + needle.len() <= bytes.len() {
        if let Some(pos) = tf[start..].find(resource_name) {
            let abs_pos = start + pos;
            let after = abs_pos + needle.len();
            // Check prefix boundary
            let prefix_ok = abs_pos == 0 || {
                let c = bytes[abs_pos - 1];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            // Check suffix boundary
            let suffix_ok = after >= bytes.len() || {
                let c = bytes[after];
                !c.is_ascii_alphanumeric() && c != b'_'
            };
            if prefix_ok && suffix_ok {
                return true;
            }
            start = abs_pos + 1;
        } else {
            break;
        }
    }
    false
}

/// Result of matching a CWE's required resources against a template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReferenceMatchResult {
    pub cwe_id: String,
    pub terrain_rule_found: bool,
    pub required_resources: Vec<ResourceMatchDetail>,
    pub present_count: usize,
    pub missing_count: usize,
    pub coverage_pct: f64,
}

/// Detail for a single required resource type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceMatchDetail {
    pub resource_type: String,
    pub terraform_name: String,
    pub present: bool,
}

/// Run reference matching for a catalog entry against its CWE terrain rules.
/// Checks ALL CWE IDs and merges required resources (union).
pub fn check_reference_match(entry: &CatalogEntry) -> ReferenceMatchResult {
    if entry.cwe_ids.is_empty() {
        return ReferenceMatchResult {
            cwe_id: "unknown".into(),
            terrain_rule_found: false,
            required_resources: vec![],
            present_count: 0,
            missing_count: 0,
            coverage_pct: 0.0,
        };
    }
    if entry.cwe_ids.len() == 1 {
        return check_reference_match_for_cwe(&entry.cwe_ids[0], &entry.template.main_tf);
    }
    // Multiple CWEs: merge required resources from all rules
    let mut all_details: Vec<ResourceMatchDetail> = Vec::new();
    let mut any_rule_found = false;
    let mut seen = std::collections::HashSet::new();
    for cwe in &entry.cwe_ids {
        let result = check_reference_match_for_cwe(cwe, &entry.template.main_tf);
        if result.terrain_rule_found {
            any_rule_found = true;
        }
        for d in result.required_resources {
            if seen.insert(d.terraform_name.clone()) {
                all_details.push(d);
            }
        }
    }
    let present_count = all_details.iter().filter(|d| d.present).count();
    let total = all_details.len();
    let coverage_pct = if total > 0 {
        (present_count as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    ReferenceMatchResult {
        cwe_id: entry.cwe_ids.join(","),
        terrain_rule_found: any_rule_found,
        required_resources: all_details,
        present_count,
        missing_count: total - present_count,
        coverage_pct,
    }
}

/// Run reference matching for a CWE against template text.
pub fn check_reference_match_for_cwe(cwe_id: &str, template_tf: &str) -> ReferenceMatchResult {
    let rule = rules::rule_for_cwe(cwe_id);

    let Some(rule) = rule else {
        return ReferenceMatchResult {
            cwe_id: cwe_id.into(),
            terrain_rule_found: false,
            required_resources: vec![],
            present_count: 0,
            missing_count: 0,
            coverage_pct: 0.0,
        };
    };

    let details: Vec<ResourceMatchDetail> = rule
        .resources
        .iter()
        .map(|r| {
            let tf_name = terraform_resource_name(&r.resource_type);
            let present = resource_present_in_template(&r.resource_type, template_tf);
            ResourceMatchDetail {
                resource_type: r.resource_type.to_string(),
                terraform_name: tf_name.to_string(),
                present,
            }
        })
        .collect();

    let present_count = details.iter().filter(|d| d.present).count();
    let total = details.len();
    let coverage_pct = if total > 0 {
        (present_count as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    ReferenceMatchResult {
        cwe_id: cwe_id.into(),
        terrain_rule_found: true,
        required_resources: details,
        present_count,
        missing_count: total - present_count,
        coverage_pct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_reference_match_known_cwe() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let result = check_reference_match(&entry);
        assert!(result.terrain_rule_found);
        assert!(result.present_count > 0, "no resources matched");
        assert!(
            result.coverage_pct > 50.0,
            "coverage too low: {}",
            result.coverage_pct
        );
    }

    #[test]
    fn test_reference_match_unknown_cwe() {
        let result = check_reference_match_for_cwe(
            "CWE-99999",
            "resource \"azurerm_resource_group\" \"rg\" {}",
        );
        assert!(!result.terrain_rule_found);
        assert_eq!(result.present_count, 0);
    }

    #[test]
    fn test_reference_match_empty_template() {
        let result = check_reference_match_for_cwe("CWE-532", "");
        assert!(result.terrain_rule_found);
        assert_eq!(result.present_count, 0);
        assert!(result.missing_count > 0);
    }

    #[test]
    fn test_terraform_resource_name_mapping() {
        assert_eq!(
            terraform_resource_name(&AzureResourceType::KeyVault),
            "azurerm_key_vault"
        );
        assert_eq!(
            terraform_resource_name(&AzureResourceType::ResourceGroup),
            "azurerm_resource_group"
        );
        assert_eq!(
            terraform_resource_name(&AzureResourceType::WebApp),
            "azurerm_linux_web_app"
        );
    }

    #[test]
    fn test_resource_present_with_alias() {
        let tf = r#"resource "azurerm_windows_web_app" "app" {}"#;
        assert!(resource_present_in_template(&AzureResourceType::WebApp, tf));
    }

    #[test]
    fn test_resource_not_present() {
        let tf = r#"resource "azurerm_resource_group" "rg" {}"#;
        assert!(!resource_present_in_template(
            &AzureResourceType::KeyVault,
            tf
        ));
    }

    #[test]
    fn test_all_flashcards_have_reasonable_coverage() {
        let cards = flashcard_gen::generate_all_flashcards();
        let mut low_coverage = 0;
        for card in &cards {
            let result = check_reference_match(card);
            if result.terrain_rule_found && result.coverage_pct < 50.0 {
                low_coverage += 1;
            }
        }
        let total = cards.len();
        assert!(
            (low_coverage as f64 / total as f64) < 0.3,
            "{low_coverage}/{total} flashcards have <50% resource coverage"
        );
    }
}
