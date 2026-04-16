//! Scanner rule catalog — CWE-based rules for Azure resource analysis.
//!
//! Each rule targets specific Azure resource types and checks properties
//! for security misconfigurations. Rules match both Terraform-style names
//! and Azure ARM resource type strings.

use crate::scanner::{PropertyCheck, ScanRule};
use crate::scanner_rules_aks;
use crate::scanner_rules_apim;
use crate::scanner_rules_appservice;
use crate::scanner_rules_container;
use crate::scanner_rules_cosmosdb;
use crate::scanner_rules_crypto;
use crate::scanner_rules_database_ext;
use crate::scanner_rules_dns;
use crate::scanner_rules_eventhub;
use crate::scanner_rules_ext;
use crate::scanner_rules_frontdoor;
use crate::scanner_rules_functions;
use crate::scanner_rules_iam;
use crate::scanner_rules_keyvault_ext;
use crate::scanner_rules_logic;
use crate::scanner_rules_monitor;
use crate::scanner_rules_network_ext;
use crate::scanner_rules_redis;
use crate::scanner_rules_servicebus;
use crate::scanner_rules_sqldb;
use crate::scanner_rules_storage_ext;
use crate::scanner_rules_vm;
use crate::scanner_rules_webapp;
use pf_types::weakness::Severity;

/// Build the complete rule catalog.
pub fn default_rules() -> Vec<ScanRule> {
    let mut rules = core_rules();
    rules.extend(network_rules());
    rules.extend(identity_rules());
    rules.extend(scanner_rules_ext::data_rules());
    rules.extend(scanner_rules_ext::compute_rules());
    rules.extend(scanner_rules_webapp::webapp_rules());
    rules.extend(scanner_rules_crypto::crypto_rules());
    rules.extend(scanner_rules_iam::iam_rules());
    rules.extend(scanner_rules_sqldb::sqldb_rules());
    rules.extend(scanner_rules_cosmosdb::cosmosdb_rules());
    rules.extend(scanner_rules_appservice::appservice_rules());
    rules.extend(scanner_rules_eventhub::eventhub_rules());
    rules.extend(scanner_rules_servicebus::servicebus_rules());
    rules.extend(scanner_rules_apim::apim_rules());
    rules.extend(scanner_rules_frontdoor::frontdoor_rules());
    rules.extend(scanner_rules_container::container_rules());
    rules.extend(scanner_rules_aks::aks_rules());
    rules.extend(scanner_rules_redis::redis_rules());
    rules.extend(scanner_rules_vm::vm_rules());
    rules.extend(scanner_rules_dns::dns_rules());
    rules.extend(scanner_rules_monitor::monitor_rules());
    rules.extend(scanner_rules_functions::functions_rules());
    rules.extend(scanner_rules_logic::logic_rules());
    rules.extend(scanner_rules_keyvault_ext::keyvault_ext_rules());
    rules.extend(scanner_rules_network_ext::network_ext_rules());
    rules.extend(scanner_rules_storage_ext::storage_ext_rules());
    rules.extend(scanner_rules_database_ext::database_ext_rules());
    rules
}

// ---------------------------------------------------------------------------
// Core rules (storage, keyvault, logging)
// ---------------------------------------------------------------------------

fn core_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-532",
            resource_type_patterns: &["log_analytics_workspace", "OperationalInsights/workspaces"],
            check: PropertyCheck::MinNumeric {
                key: "retentionInDays".into(),
                min: 90.0,
            },
            severity: Severity::Medium,
            title: "Log retention below 90 days",
            description: "Insufficient log retention may violate compliance \
                          requirements and hinder forensic analysis.",
            remediation: Some("Set retentionInDays >= 90 on the workspace."),
        },
        ScanRule {
            cwe_id: "CWE-522",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Equals {
                key: "enableSoftDelete".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "Key Vault soft delete disabled",
            description: "Without soft delete, deleted secrets cannot be \
                          recovered, increasing risk of credential loss.",
            remediation: Some("Enable soft delete on the Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-522",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Equals {
                key: "enablePurgeProtection".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "Key Vault purge protection disabled",
            description: "Without purge protection, soft-deleted secrets can \
                          be permanently removed before the retention period.",
            remediation: Some("Enable purge protection on the Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Equals {
                key: "allowBlobPublicAccess".into(),
                expected: serde_json::Value::Bool(false),
            },
            severity: Severity::Critical,
            title: "Blob public access enabled",
            description: "Public blob access allows unauthenticated reads of \
                          storage data, risking data exposure.",
            remediation: Some("Set allowBlobPublicAccess to false."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                {
                    Some("TLS1_2") => None,
                    Some(v) => Some(format!("minimumTlsVersion is {v}, expected TLS1_2")),
                    None => Some("minimumTlsVersion not set (expected TLS1_2)".into()),
                }
            })),
            severity: Severity::High,
            title: "Storage account TLS version below 1.2",
            description: "Allowing TLS versions below 1.2 exposes data in \
                          transit to known protocol weaknesses.",
            remediation: Some("Set minimumTlsVersion to TLS1_2 on the storage account."),
        },
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                match r
                    .properties
                    .get("supportsHttpsTrafficOnly")
                    .and_then(|v| v.as_bool())
                {
                    Some(true) => None,
                    Some(false) => Some("HTTPS-only traffic is disabled".into()),
                    None => Some("supportsHttpsTrafficOnly not set".into()),
                }
            })),
            severity: Severity::High,
            title: "Storage account allows non-HTTPS traffic",
            description: "Allowing HTTP traffic to storage accounts exposes \
                          data in transit to interception.",
            remediation: Some("Set supportsHttpsTrafficOnly to true."),
        },
        ScanRule {
            cwe_id: "CWE-798",
            resource_type_patterns: &["*"],
            check: PropertyCheck::CredentialPattern,
            severity: Severity::Critical,
            title: "Possible hardcoded credential in resource properties",
            description: "Resource properties contain values that look like \
                          hardcoded secrets, keys, or passwords.",
            remediation: Some(
                "Move credentials to Azure Key Vault and reference them \
                 via Key Vault references.",
            ),
        },
    ]
}

// ---------------------------------------------------------------------------
// Network rules (NSG, public IP, endpoints)
// ---------------------------------------------------------------------------

fn network_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_patterns: &["networkSecurityGroup", "Network/networkSecurityGroups"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rules = r.properties.get("securityRules")?.as_array()?;
                for rule in rules {
                    let props = rule.get("properties")?;
                    let access = props.get("access")?.as_str()?;
                    let dir = props.get("direction")?.as_str()?;
                    // Check both singular and plural Azure fields
                    let src_single = props
                        .get("sourceAddressPrefix")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let src_plural = props
                        .get("sourceAddressPrefixes")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .any(|v| v.as_str() == Some("*") || v.as_str() == Some("0.0.0.0/0"))
                        })
                        .unwrap_or(false);
                    let port_single = props
                        .get("destinationPortRange")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let port_plural = props
                        .get("destinationPortRanges")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter().any(|v| {
                                v.as_str() == Some("*")
                                    || v.as_str() == Some("22")
                                    || v.as_str() == Some("3389")
                            })
                        })
                        .unwrap_or(false);
                    let src_open = src_single == "*" || src_single == "0.0.0.0/0" || src_plural;
                    let port_sensitive = port_single == "*"
                        || port_single == "22"
                        || port_single == "3389"
                        || port_plural;
                    if access == "Allow" && dir == "Inbound" && src_open && port_sensitive {
                        let src_desc = if src_single.is_empty() {
                            "prefixes"
                        } else {
                            src_single
                        };
                        let port_desc = if port_single.is_empty() {
                            "ranges"
                        } else {
                            port_single
                        };
                        return Some(format!("NSG allows inbound {port_desc} from {src_desc}"));
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "NSG allows unrestricted inbound access",
            description: "A network security group rule allows inbound access \
                          from any source to sensitive ports (SSH/RDP/all).",
            remediation: Some("Restrict NSG inbound rules to specific source IPs."),
        },
        ScanRule {
            cwe_id: "CWE-200",
            resource_type_patterns: &["publicIPAddress", "Network/publicIPAddresses"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let alloc = r
                    .properties
                    .get("publicIPAllocationMethod")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if alloc == "Static" {
                    Some("Static public IP may expose services to the internet".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Static public IP assigned",
            description: "Static public IP addresses provide a fixed attack \
                          surface. Ensure associated NSG rules are restrictive.",
            remediation: Some("Review NSG rules on resources using this public IP."),
        },
        ScanRule {
            cwe_id: "CWE-918",
            resource_type_patterns: &["function_app", "Web/sites"],
            check: PropertyCheck::MustExist {
                key: "ipRestrictions".into(),
            },
            severity: Severity::Medium,
            title: "Function App has no IP restrictions",
            description: "Without IP restrictions a Function App is \
                          reachable from any source, increasing SSRF risk.",
            remediation: Some("Configure ipRestrictions to limit inbound access."),
        },
    ]
}

// ---------------------------------------------------------------------------
// Identity and access rules
// ---------------------------------------------------------------------------

fn identity_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-269",
            resource_type_patterns: &["role_assignment", "Authorization/roleAssignments"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let role = r.properties.get("roleDefinitionName")?.as_str()?;
                let scope = r.properties.get("scope")?.as_str().unwrap_or("");
                if (role == "Owner" || role == "Contributor") && scope.matches('/').count() <= 2 {
                    Some(format!("role '{role}' assigned at broad scope '{scope}'"))
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "Over-privileged role at subscription scope",
            description: "Owner or Contributor at subscription scope grants \
                          excessive privileges that violate least-privilege.",
            remediation: Some("Narrow the role assignment to the smallest required scope."),
        },
        ScanRule {
            cwe_id: "CWE-269",
            resource_type_patterns: &["role_assignment", "Authorization/roleAssignments"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let role = r.properties.get("roleDefinitionName")?.as_str()?;
                let scope = r.properties.get("scope")?.as_str().unwrap_or("");
                if role == "User Access Administrator" && scope.matches('/').count() <= 2 {
                    Some(format!("'{role}' at subscription scope '{scope}'"))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "User Access Administrator at subscription scope",
            description: "User Access Administrator can grant any role to \
                          any principal, enabling privilege escalation.",
            remediation: Some("Restrict User Access Administrator to resource group scope."),
        },
        ScanRule {
            cwe_id: "CWE-287",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rbac = r
                    .properties
                    .get("enableRbacAuthorization")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if rbac {
                    None
                } else {
                    Some("Key Vault uses access policies instead of RBAC".into())
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault not using RBAC authorization",
            description: "Access policies are harder to audit than RBAC \
                          and don't integrate with Conditional Access.",
            remediation: Some("Enable RBAC authorization on the Key Vault."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_count() {
        let rules = default_rules();
        assert!(
            rules.len() >= 200,
            "expected 200+ rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_all_rules_have_remediation() {
        for rule in &default_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_unique_cwe_coverage() {
        let rules = default_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 200,
            "expected 200+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }

    #[test]
    fn test_all_patterns_non_empty() {
        for rule in &default_rules() {
            assert!(
                !rule.resource_type_patterns.is_empty(),
                "Rule {} has empty patterns",
                rule.title
            );
        }
    }
}
