//! Plan-time validation: `terraform plan -json` analysis.
//!
//! Loop 2 of the multi-loop validation architecture. Compares planned
//! resources against CWE terrain rule requirements. Parsing is delegated
//! to `plan_parsing`.

use std::collections::HashMap;

use pf_catalog::CatalogEntry;
use pf_terrain::rules;
use pf_types::resource::AzureResourceType;
use serde::{Deserialize, Serialize};

use crate::plan_parsing;

/// Result of plan-time analysis for a single template.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanAnalysisResult {
    pub cwe_id: String,
    pub method: PlanMethod,
    pub planned_resources: Vec<PlannedResource>,
    pub resource_match: ResourceMatchResult,
    pub misconfig_match: MisconfigMatchResult,
    pub overall_pass: bool,
    pub findings: Vec<String>,
}

/// How the plan analysis was performed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanMethod {
    TerraformPlan,
    HclFallback,
}

/// A resource extracted from `terraform plan -json` or HCL parsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedResource {
    pub resource_type: String,
    pub name: String,
    pub attributes: HashMap<String, serde_json::Value>,
}

/// Result of matching planned resources against terrain rule requirements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceMatchResult {
    pub terrain_rule_found: bool,
    pub required_types: Vec<String>,
    pub matched_types: Vec<String>,
    pub missing_types: Vec<String>,
    pub coverage_pct: f64,
}

/// Result of checking intentional misconfigurations in planned attributes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MisconfigMatchResult {
    pub expected_count: usize,
    pub found_count: usize,
    pub coverage_pct: f64,
    pub matched: Vec<String>,
    pub missing: Vec<String>,
}

/// Run plan-time analysis on a catalog entry.
pub fn analyze_plan(entry: &CatalogEntry) -> PlanAnalysisResult {
    let cwe_id = entry.cwe_ids.first().cloned().unwrap_or_default();

    let (method, planned) = match plan_parsing::run_terraform_plan(entry) {
        Some(resources) => (PlanMethod::TerraformPlan, resources),
        None => {
            tracing::info!(
                cwe_id = %cwe_id,
                "terraform plan unavailable, using HCL fallback parser"
            );
            (
                PlanMethod::HclFallback,
                plan_parsing::parse_hcl_resources(&entry.template.main_tf),
            )
        }
    };

    let resource_match = match_resources_to_terrain(&cwe_id, &planned);
    let misconfig_match = match_misconfigs(&cwe_id, &planned, &entry.template.main_tf);

    let mut findings = Vec::new();
    if !resource_match.terrain_rule_found {
        findings.push(format!("No terrain rule found for {cwe_id}"));
    }
    for missing in &resource_match.missing_types {
        findings.push(format!("Missing planned resource type: {missing}"));
    }
    for missing in &misconfig_match.missing {
        findings.push(format!("Missing misconfiguration: {missing}"));
    }

    let overall_pass = resource_match.coverage_pct >= 50.0
        && (misconfig_match.expected_count == 0 || misconfig_match.coverage_pct >= 50.0);

    PlanAnalysisResult {
        cwe_id,
        method,
        planned_resources: planned,
        resource_match,
        misconfig_match,
        overall_pass,
        findings,
    }
}

/// Map AzureResourceType to terraform resource type name.
fn azure_type_to_terraform(rt: &AzureResourceType) -> &'static str {
    match rt {
        AzureResourceType::ResourceGroup => "azurerm_resource_group",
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
        AzureResourceType::BlobContainer => "azurerm_storage_container",
        AzureResourceType::PrivateEndpoint => "azurerm_private_endpoint",
        AzureResourceType::AppServicePlan => "azurerm_service_plan",
        AzureResourceType::DiagnosticSetting => "azurerm_monitor_diagnostic_setting",
        AzureResourceType::EntraIdUser => "azuread_user",
        AzureResourceType::EntraIdGroup => "azuread_group",
        AzureResourceType::EntraIdDirectoryRole => "azuread_directory_role_assignment",
        AzureResourceType::AppRegistration => "azuread_application",
        AzureResourceType::ExchangeOnlineMailbox => "azuread_user",
        AzureResourceType::LogicApp => "azurerm_logic_app_workflow",
        AzureResourceType::PimRoleAssignment => "azurerm_pim_eligible_role_assignment",
        AzureResourceType::AccessPolicy => "azurerm_key_vault_access_policy",
    }
}

/// Compare planned resources against terrain rule requirements.
fn match_resources_to_terrain(cwe_id: &str, planned: &[PlannedResource]) -> ResourceMatchResult {
    let rule = match rules::rule_for_cwe(cwe_id) {
        Some(r) => r,
        None => {
            return ResourceMatchResult {
                terrain_rule_found: false,
                required_types: vec![],
                matched_types: vec![],
                missing_types: vec![],
                coverage_pct: 0.0,
            };
        }
    };

    let planned_types: Vec<&str> = planned.iter().map(|r| r.resource_type.as_str()).collect();
    let required_tf_types: Vec<String> = rule
        .resources
        .iter()
        .map(|r| azure_type_to_terraform(&r.resource_type).to_string())
        .collect();

    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for req in &required_tf_types {
        if planned_types.iter().any(|p| types_match(p, req)) {
            matched.push(req.clone());
        } else {
            missing.push(req.clone());
        }
    }

    let coverage = if required_tf_types.is_empty() {
        100.0
    } else {
        (matched.len() as f64 / required_tf_types.len() as f64) * 100.0
    };

    ResourceMatchResult {
        terrain_rule_found: true,
        required_types: required_tf_types,
        matched_types: matched,
        missing_types: missing,
        coverage_pct: coverage,
    }
}

/// Normalize linux/windows terraform type variants for comparison.
fn types_match(planned: &str, required: &str) -> bool {
    if planned == required {
        return true;
    }
    let normalize = |s: &str| s.replace("_linux_", "_").replace("_windows_", "_");
    normalize(planned) == normalize(required)
}

/// Check planned attributes for intentional misconfigurations from terrain rules.
fn match_misconfigs(
    cwe_id: &str,
    planned: &[PlannedResource],
    hcl_text: &str,
) -> MisconfigMatchResult {
    let rule = match rules::rule_for_cwe(cwe_id) {
        Some(r) => r,
        None => {
            return MisconfigMatchResult {
                expected_count: 0,
                found_count: 0,
                coverage_pct: 100.0,
                matched: vec![],
                missing: vec![],
            };
        }
    };

    let all_misconfigs: Vec<_> = rule
        .resources
        .iter()
        .flat_map(|r| r.intentional_misconfigs.iter())
        .collect();

    if all_misconfigs.is_empty() {
        return MisconfigMatchResult {
            expected_count: 0,
            found_count: 0,
            coverage_pct: 100.0,
            matched: vec![],
            missing: vec![],
        };
    }

    let all_attrs: HashMap<&str, &serde_json::Value> = planned
        .iter()
        .flat_map(|r| r.attributes.iter().map(|(k, v)| (k.as_str(), v)))
        .collect();

    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for mc in &all_misconfigs {
        if check_misconfig_present(mc, &all_attrs, hcl_text) {
            matched.push(mc.name.clone());
        } else {
            missing.push(mc.name.clone());
        }
    }

    let coverage = (matched.len() as f64 / all_misconfigs.len() as f64) * 100.0;

    MisconfigMatchResult {
        expected_count: all_misconfigs.len(),
        found_count: matched.len(),
        coverage_pct: coverage,
        matched,
        missing,
    }
}

/// Check if a misconfiguration is present in planned attributes or HCL text.
fn check_misconfig_present(
    mc: &pf_types::resource::Misconfiguration,
    attrs: &HashMap<&str, &serde_json::Value>,
    hcl_text: &str,
) -> bool {
    if let Some(val) = attrs.get(mc.setting.as_str())
        && **val == mc.vulnerable_value
    {
        return true;
    }

    let setting_lower = mc.setting.to_lowercase();
    let vuln_str = match &mc.vulnerable_value {
        serde_json::Value::String(s) => s.to_lowercase(),
        serde_json::Value::Bool(b) => b.to_string(),
        other => other.to_string().to_lowercase(),
    };

    let hcl_lower = hcl_text.to_lowercase();
    hcl_lower.contains(&setting_lower) || hcl_lower.contains(&vuln_str)
}

/// Analyze plans for multiple catalog entries.
pub fn analyze_plans(entries: &[CatalogEntry]) -> Vec<PlanAnalysisResult> {
    entries.iter().map(analyze_plan).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_catalog::flashcard_gen;

    #[test]
    fn test_analyze_plan_known_cwe() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let result = analyze_plan(&entry);
        assert_eq!(result.cwe_id, "CWE-532");
        assert!(result.resource_match.terrain_rule_found);
        assert!(!result.resource_match.required_types.is_empty());
    }

    #[test]
    fn test_analyze_plan_unknown_cwe() {
        let mut entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        entry.cwe_ids = vec!["CWE-99999".to_string()];
        let result = analyze_plan(&entry);
        assert!(!result.resource_match.terrain_rule_found);
    }

    #[test]
    fn test_types_match_exact() {
        assert!(types_match("azurerm_key_vault", "azurerm_key_vault"));
        assert!(!types_match("azurerm_key_vault", "azurerm_storage_account"));
    }

    #[test]
    fn test_types_match_linux_windows_variants() {
        assert!(types_match(
            "azurerm_windows_web_app",
            "azurerm_linux_web_app"
        ));
        assert!(types_match(
            "azurerm_windows_function_app",
            "azurerm_linux_function_app"
        ));
    }

    #[test]
    fn test_resource_match_cwe532() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let planned = plan_parsing::parse_hcl_resources(&entry.template.main_tf);
        let result = match_resources_to_terrain("CWE-532", &planned);
        assert!(result.terrain_rule_found);
        assert!(
            result.coverage_pct >= 50.0,
            "coverage too low: {} (matched: {:?}, missing: {:?})",
            result.coverage_pct,
            result.matched_types,
            result.missing_types
        );
    }

    #[test]
    fn test_misconfig_match_cwe532() {
        let entry = flashcard_gen::generate_flashcard("CWE-532").unwrap();
        let planned = plan_parsing::parse_hcl_resources(&entry.template.main_tf);
        let result = match_misconfigs("CWE-532", &planned, &entry.template.main_tf);
        assert!(
            result.coverage_pct >= 50.0,
            "misconfig coverage low: {} (matched: {:?}, missing: {:?})",
            result.coverage_pct,
            result.matched,
            result.missing
        );
    }

    #[test]
    fn test_analyze_plan_serialization() {
        let entry = flashcard_gen::generate_flashcard("CWE-79").unwrap();
        let result = analyze_plan(&entry);
        let json = serde_json::to_string(&result).unwrap();
        let parsed: PlanAnalysisResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, result.cwe_id);
    }

    #[test]
    fn test_analyze_plans_multiple() {
        let entries: Vec<_> = ["CWE-532", "CWE-79", "CWE-89"]
            .iter()
            .filter_map(|cwe| flashcard_gen::generate_flashcard(cwe))
            .collect();
        let results = analyze_plans(&entries);
        assert_eq!(results.len(), entries.len());
        assert!(results.iter().all(|r| r.resource_match.terrain_rule_found));
    }

    #[test]
    #[ignore] // Runs plan analysis on 100+ CWEs (~5min). Use: cargo test -- --ignored
    fn test_all_flashcards_plan_analysis() {
        let cards = flashcard_gen::generate_all_flashcards();
        let results = analyze_plans(&cards);
        let passing = results.iter().filter(|r| r.overall_pass).count();
        let total = results.len();
        assert!(
            passing as f64 / total as f64 >= 0.6,
            "only {passing}/{total} passed plan analysis"
        );
    }
}
