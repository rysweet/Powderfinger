//! Scanner rules for crypto, key management, and data-at-rest protection.
//!
//! Covers CWEs related to encryption strength, key lifecycle, certificate
//! validation, and secrets management for Key Vault, Storage, and SQL.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Cryptographic and key management rules.
pub fn crypto_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-326",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                // Storage uses "TLS1_2" format
                if tls == "TLS1_2" || tls == "TLS1_3" {
                    None
                } else {
                    Some(format!(
                        "minimumTlsVersion is '{tls}' — inadequate encryption strength"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Storage account uses weak TLS version",
            description: "TLS versions below 1.2 are vulnerable to known \
                          cryptographic attacks (POODLE, BEAST).",
            remediation: Some("Set minimumTlsVersion to TLS1_2."),
        },
        ScanRule {
            cwe_id: "CWE-324",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                // Check if key rotation is configured
                let rotation = r
                    .properties
                    .get("enableAutoRotation")
                    .and_then(|v| v.as_bool());
                let expiry = r
                    .properties
                    .get("keyExpirationPeriodInDays")
                    .and_then(|v| v.as_f64());
                if rotation == Some(true) || expiry.is_some() {
                    None
                } else {
                    Some("No key rotation or expiration policy configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault has no key rotation policy",
            description: "Keys without rotation policies may remain valid \
                          indefinitely, increasing exposure window after compromise.",
            remediation: Some("Configure key expiration and auto-rotation on the Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-312",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r.properties.get("encryption");
                match enc {
                    Some(v) => {
                        let svc = v.get("services");
                        let blob_enabled = svc
                            .and_then(|s| s.get("blob"))
                            .and_then(|b| b.get("enabled"))
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if blob_enabled {
                            None
                        } else {
                            Some("Blob encryption not enabled".into())
                        }
                    }
                    None => Some("No encryption configuration found on storage account".into()),
                }
            })),
            severity: Severity::High,
            title: "Storage account data not encrypted at rest",
            description: "Cleartext storage of sensitive data violates \
                          data protection requirements.",
            remediation: Some(
                "Enable encryption for all storage services (blob, file, table, queue).",
            ),
        },
        ScanRule {
            cwe_id: "CWE-327",
            resource_type_patterns: &["Sql/servers", "sql_server"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tde = r
                    .properties
                    .get("transparentDataEncryption")
                    .and_then(|v| v.as_str());
                match tde {
                    Some("Enabled") => None,
                    Some(v) => Some(format!("TDE is '{v}', expected Enabled")),
                    None => {
                        // Also check nested form
                        let state = r
                            .properties
                            .get("transparentDataEncryptionState")
                            .and_then(|v| v.as_str());
                        match state {
                            Some("Enabled") => None,
                            _ => Some("Transparent Data Encryption not confirmed enabled".into()),
                        }
                    }
                }
            })),
            severity: Severity::High,
            title: "SQL Server transparent data encryption not enabled",
            description: "Without TDE, database files stored on disk are \
                          readable if physical media is compromised.",
            remediation: Some("Enable Transparent Data Encryption on the SQL Server."),
        },
        ScanRule {
            cwe_id: "CWE-295",
            resource_type_patterns: &["app_service", "Web/sites"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let mode = r
                    .properties
                    .get("clientCertMode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let enabled = r
                    .properties
                    .get("clientCertEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if enabled && (mode == "Required" || mode == "OptionalInteractiveUser") {
                    None
                } else if enabled {
                    Some(format!(
                        "Client cert enabled but mode is '{mode}' (not Required)"
                    ))
                } else {
                    None // Not requiring client certs is valid, just checked by CWE-200
                }
            })),
            severity: Severity::Medium,
            title: "Client certificate mode not enforced",
            description: "When client certificates are enabled but not required, \
                          unauthenticated clients can bypass mTLS.",
            remediation: Some("Set clientCertMode to Required if client certificates are enabled."),
        },
        ScanRule {
            cwe_id: "CWE-922",
            resource_type_patterns: &["storage_account", "Storage/storageAccounts"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let net = r.properties.get("networkAcls");
                let default_action = net
                    .and_then(|n| n.get("defaultAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if default_action == "Deny" {
                    None
                } else {
                    Some(format!(
                        "Network default action is '{default_action}' — storage accessible from all networks"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Storage account network access not restricted",
            description: "Storage accounts accessible from all networks risk \
                          insecure storage of sensitive information.",
            remediation: Some(
                "Set networkAcls.defaultAction to Deny and add allowed network rules.",
            ),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crypto_rule_count() {
        let rules = crypto_rules();
        assert!(
            rules.len() >= 6,
            "expected 6+ crypto rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_crypto_rules_have_remediation() {
        for rule in &crypto_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_crypto_unique_cwes() {
        let rules = crypto_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(cwe_ids.len() >= 5, "expected 5+ unique CWEs");
    }
}
