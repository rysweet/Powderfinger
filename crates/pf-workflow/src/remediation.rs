//! Remediation validation — apply fix templates, re-scan, verify resolved.
//!
//! Implements the apply→scan→verify cycle for confirming that a
//! remediation actually resolves the finding it claims to fix.

use pf_agent::context::Finding;
use serde::{Deserialize, Serialize};

/// A remediation plan for a specific finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationPlan {
    /// Finding this plan addresses.
    pub finding_id: String,
    /// CWE that was detected.
    pub cwe_id: String,
    /// Resource being fixed.
    pub resource_id: String,
    /// Azure resource type (ARM format).
    pub resource_type: String,
    /// Human-readable description of the fix.
    pub description: String,
    /// Terraform HCL snippet that applies the fix.
    pub terraform_fix: Option<String>,
    /// Azure CLI commands that apply the fix.
    pub az_cli_commands: Vec<String>,
    /// Current status of this remediation.
    pub status: RemediationStatus,
}

/// Lifecycle status of a remediation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RemediationStatus {
    /// Plan generated, not yet applied.
    Planned,
    /// Fix is being applied.
    Applying,
    /// Fix applied, awaiting verification scan.
    Applied,
    /// Verification scan running.
    Verifying,
    /// Finding no longer detected — fix confirmed.
    Verified,
    /// Finding still detected after fix — remediation failed.
    Failed,
    /// Remediation was rolled back.
    RolledBack,
}

impl std::fmt::Display for RemediationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Planned => write!(f, "planned"),
            Self::Applying => write!(f, "applying"),
            Self::Applied => write!(f, "applied"),
            Self::Verifying => write!(f, "verifying"),
            Self::Verified => write!(f, "verified"),
            Self::Failed => write!(f, "failed"),
            Self::RolledBack => write!(f, "rolled-back"),
        }
    }
}

/// Result of a remediation validation cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    /// The remediation plan that was validated.
    pub plan_id: String,
    /// Whether the finding was resolved.
    pub resolved: bool,
    /// Findings still present after remediation (should be empty if resolved).
    pub remaining_findings: Vec<Finding>,
    /// Number of scan rules checked.
    pub rules_checked: usize,
    /// Duration of the verify scan in milliseconds.
    pub verify_duration_ms: u64,
}

/// Generate a remediation plan from a finding.
///
/// Maps CWE + resource type to appropriate Terraform fix templates
/// and Azure CLI commands. Returns `None` if no remediation is known.
pub fn plan_remediation(finding: &Finding) -> Option<RemediationPlan> {
    let (terraform_fix, az_commands) = match (finding.cwe_id.as_str(), &finding.resource_type) {
        // Storage: public blob access
        ("CWE-284", rt) if rt.contains("Storage") || rt.contains("storage") => (
            Some(
                r#"resource "azurerm_storage_account" "fix" {
  allow_nested_items_to_be_public = false
}"#
                .into(),
            ),
            vec![format!(
                "az storage account update --name {{name}} \
                 --resource-group {{rg}} --allow-blob-public-access false"
            )],
        ),
        // Storage: TLS version
        ("CWE-326", rt) if rt.contains("Storage") || rt.contains("storage") => (
            Some(
                r#"resource "azurerm_storage_account" "fix" {
  min_tls_version = "TLS1_2"
}"#
                .into(),
            ),
            vec![format!(
                "az storage account update --name {{name}} \
                 --resource-group {{rg}} --min-tls-version TLS1_2"
            )],
        ),
        // Key Vault: soft delete
        ("CWE-693", rt) if rt.contains("KeyVault") || rt.contains("key_vault") => (
            Some(
                r#"resource "azurerm_key_vault" "fix" {
  soft_delete_retention_days = 90
  purge_protection_enabled   = true
}"#
                .into(),
            ),
            vec![format!(
                "az keyvault update --name {{name}} \
                 --enable-purge-protection true"
            )],
        ),
        // SQL: threat detection
        ("CWE-89", rt) if rt.contains("Sql") || rt.contains("sql") => (
            Some(
                r#"resource "azurerm_mssql_server_security_alert_policy" "fix" {
  state = "Enabled"
}"#
                .into(),
            ),
            vec![format!(
                "az sql server threat-policy update --server {{name}} \
                 --resource-group {{rg}} --state Enabled"
            )],
        ),
        // SQL: TDE encryption
        ("CWE-311", rt) if rt.contains("Sql") || rt.contains("sql") => (
            Some(
                r#"resource "azurerm_mssql_database" "fix" {
  transparent_data_encryption_enabled = true
}"#
                .into(),
            ),
            vec![format!(
                "az sql db tde set --server {{name}} --database {{db}} \
                 --resource-group {{rg}} --status Enabled"
            )],
        ),
        // NSG: unrestricted inbound
        ("CWE-284", rt) if rt.contains("Network") || rt.contains("nsg") => (
            Some(
                r#"resource "azurerm_network_security_rule" "fix" {
  access    = "Deny"
  direction = "Inbound"
  source_address_prefix = "Internet"
}"#
                .into(),
            ),
            vec![format!(
                "az network nsg rule update --nsg-name {{name}} \
                 --resource-group {{rg}} --name {{rule}} \
                 --access Deny"
            )],
        ),
        // Web app: HTTPS only
        ("CWE-319", rt) if rt.contains("Web") || rt.contains("web") => (
            Some(
                r#"resource "azurerm_app_service" "fix" {
  https_only = true
}"#
                .into(),
            ),
            vec![format!(
                "az webapp update --name {{name}} \
                 --resource-group {{rg}} --set httpsOnly=true"
            )],
        ),
        // Web app: minimum TLS
        ("CWE-327", rt) if rt.contains("Web") || rt.contains("web") => (
            Some(
                r#"resource "azurerm_app_service" "fix" {
  site_config {
    min_tls_version = "1.2"
  }
}"#
                .into(),
            ),
            vec![format!(
                "az webapp config set --name {{name}} \
                 --resource-group {{rg}} --min-tls-version 1.2"
            )],
        ),
        // Path traversal: enforce validated storage container ACLs
        ("CWE-22", rt) if rt.contains("Storage") || rt.contains("storage") => (
            Some(
                r#"resource "azurerm_storage_container" "fix" {
  container_access_type = "private"
}"#
                .into(),
            ),
            vec![format!(
                "az storage container set-permission --name {{name}} \
                 --account-name {{account}} --public-access off"
            )],
        ),
        // XSS / injection: front App Service with Application Gateway WAF
        ("CWE-79", rt) if rt.contains("Web") || rt.contains("Application") => (
            Some(
                r#"resource "azurerm_web_application_firewall_policy" "fix" {
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }
}"#
                .into(),
            ),
            vec![format!(
                "az network application-gateway waf-policy update --name {{name}} \
                 --resource-group {{rg}} --state Enabled --mode Prevention"
            )],
        ),
        // Information exposure: disable diagnostic-log public exposure
        ("CWE-200", _) => (
            Some(
                r#"resource "azurerm_monitor_diagnostic_setting" "fix" {
  enabled_log { category = "AuditEvent" }
  metric { category = "AllMetrics"; enabled = true }
}"#
                .into(),
            ),
            vec![format!(
                "az monitor diagnostic-settings create --name fix \
                 --resource {{resource_id}} --logs '[{{\"category\":\"AuditEvent\",\"enabled\":true}}]'"
            )],
        ),
        // Generic remediation from finding text
        _ => {
            if let Some(ref rem) = finding.remediation {
                (None, vec![format!("# Manual: {rem}")])
            } else {
                return None;
            }
        }
    };

    Some(RemediationPlan {
        finding_id: finding.id.clone(),
        cwe_id: finding.cwe_id.clone(),
        resource_id: finding.resource_id.clone(),
        resource_type: finding.resource_type.clone(),
        description: finding
            .remediation
            .clone()
            .unwrap_or_else(|| format!("Fix {} on {}", finding.cwe_id, finding.resource_type)),
        terraform_fix,
        az_cli_commands: az_commands,
        status: RemediationStatus::Planned,
    })
}

/// Check if a finding is resolved by comparing pre and post scan results.
///
/// A finding is considered resolved if no finding with the same CWE and
/// resource ID appears in the post-remediation findings.
pub fn is_finding_resolved(original: &Finding, post_scan_findings: &[Finding]) -> bool {
    !post_scan_findings.iter().any(|f| {
        f.cwe_id == original.cwe_id
            && f.resource_id == original.resource_id
            && f.resource_type == original.resource_type
    })
}

/// Validate a batch of remediation plans against post-scan results.
pub fn validate_remediations(
    plans: &[RemediationPlan],
    post_scan_findings: &[Finding],
) -> Vec<(String, bool)> {
    plans
        .iter()
        .map(|plan| {
            let resolved = !post_scan_findings.iter().any(|f| {
                f.cwe_id == plan.cwe_id
                    && f.resource_id == plan.resource_id
                    && f.resource_type == plan.resource_type
            });
            (plan.finding_id.clone(), resolved)
        })
        .collect()
}

#[cfg(test)]
#[path = "remediation_tests.rs"]
mod tests;
