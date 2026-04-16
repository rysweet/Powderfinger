//! Scanner rules for secret and key management.
//!
//! Covers CWEs related to Key Vault secrets, certificates, key rotation,
//! expiration policies, and credential hygiene.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Secret and key management rules.
pub fn secrets_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-324",
            resource_type_patterns: &["key_vault_key", "KeyVault/vaults/keys"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rotation = r
                    .properties
                    .get("rotationPolicy")
                    .and_then(|v| v.get("lifetimeActions"));
                match rotation {
                    Some(_) => None,
                    None => Some("Key has no rotation policy configured".into()),
                }
            })),
            severity: Severity::High,
            title: "Key Vault key without rotation policy",
            description: "Keys without rotation policies may remain in use \
                          indefinitely, increasing exposure from compromised keys.",
            remediation: Some("Configure a key rotation policy with automatic rotation."),
        },
        ScanRule {
            cwe_id: "CWE-261",
            resource_type_patterns: &["key_vault_secret", "KeyVault/vaults/secrets"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let exp = r
                    .properties
                    .get("attributes")
                    .and_then(|v| v.get("expires"));
                match exp {
                    Some(_) => None,
                    None => Some("Secret has no expiration date set".into()),
                }
            })),
            severity: Severity::High,
            title: "Key Vault secret without expiration",
            description: "Secrets without expiration dates may remain valid \
                          indefinitely, violating credential rotation policies.",
            remediation: Some("Set an expiration date on all Key Vault secrets."),
        },
        ScanRule {
            cwe_id: "CWE-261",
            resource_type_patterns: &["key_vault_certificate", "KeyVault/vaults/certificates"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto_renew = r
                    .properties
                    .get("policy")
                    .and_then(|v| v.get("lifetimeActions"))
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match auto_renew {
                    Some(true) => None,
                    _ => Some("Certificate has no auto-renewal policy".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault certificate without auto-renewal",
            description: "Certificates without auto-renewal may expire \
                          unexpectedly, causing service outages.",
            remediation: Some("Configure lifetime actions for automatic certificate renewal."),
        },
        ScanRule {
            cwe_id: "CWE-321",
            resource_type_patterns: &["key_vault_key", "KeyVault/vaults/keys"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let key_size = r
                    .properties
                    .get("key")
                    .and_then(|v| v.get("n"))
                    .and_then(|v| v.as_str())
                    .map(|n| n.len());
                match key_size {
                    Some(len) if len >= 342 => None, // 2048-bit RSA key
                    Some(len) => Some(format!("RSA key appears undersized (modulus length {len})")),
                    None => None, // EC keys won't have 'n'
                }
            })),
            severity: Severity::High,
            title: "Key Vault RSA key with insufficient size",
            description: "RSA keys smaller than 2048 bits are considered \
                          weak and may be vulnerable to factoring attacks.",
            remediation: Some("Use RSA keys of at least 2048 bits (preferably 4096)."),
        },
        ScanRule {
            cwe_id: "CWE-320",
            resource_type_patterns: &["key_vault_key", "KeyVault/vaults/keys"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enabled = r
                    .properties
                    .get("attributes")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                let exp = r
                    .properties
                    .get("attributes")
                    .and_then(|v| v.get("expires"));
                if enabled == Some(true) && exp.is_none() {
                    Some("Active key with no expiration date".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Active Key Vault key without expiration",
            description: "Enabled keys without expiration dates remain \
                          usable indefinitely, violating key lifecycle policies.",
            remediation: Some("Set an expiration date on all active keys."),
        },
        ScanRule {
            cwe_id: "CWE-922",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let net_acls = r
                    .properties
                    .get("networkAcls")
                    .and_then(|v| v.get("defaultAction"))
                    .and_then(|v| v.as_str());
                match net_acls {
                    Some("Deny") => None,
                    _ => Some("Key Vault firewall default action is not Deny".into()),
                }
            })),
            severity: Severity::High,
            title: "Key Vault firewall allows all networks",
            description: "Without network restrictions, the Key Vault is \
                          accessible from any network, increasing attack surface.",
            remediation: Some("Set Key Vault networkAcls defaultAction to Deny."),
        },
        ScanRule {
            cwe_id: "CWE-523",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let pe = r
                    .properties
                    .get("privateEndpointConnections")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match pe {
                    Some(true) => None,
                    _ => Some("Key Vault has no private endpoint connections".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault without private endpoint",
            description: "Without private endpoints, Key Vault traffic \
                          traverses the public internet.",
            remediation: Some("Configure private endpoints for Key Vault access."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticSettings")
                    .and_then(|v| v.as_array())
                    .map(|a| !a.is_empty());
                match diag {
                    Some(true) => None,
                    _ => Some("Key Vault has no diagnostic settings".into()),
                }
            })),
            severity: Severity::High,
            title: "Key Vault without diagnostic logging",
            description: "Without diagnostic logs, access to secrets and keys \
                          cannot be audited or monitored for suspicious activity.",
            remediation: Some("Enable diagnostic settings to send logs to Log Analytics."),
        },
        ScanRule {
            cwe_id: "CWE-256",
            resource_type_patterns: &["Web/sites", "function_app", "app_service"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let settings = r
                    .properties
                    .get("siteConfig")
                    .and_then(|v| v.get("appSettings"))
                    .and_then(|v| v.as_array());
                if let Some(arr) = settings {
                    for s in arr {
                        let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let val = s.get("value").and_then(|v| v.as_str()).unwrap_or("");
                        let name_lc = name.to_lowercase();
                        if (name_lc.contains("password")
                            || name_lc.contains("secret")
                            || name_lc.contains("key")
                            || name_lc.contains("connection"))
                            && !val.starts_with("@Microsoft.KeyVault")
                            && !val.is_empty()
                        {
                            return Some(format!(
                                "App setting '{name}' appears to contain a secret not from Key Vault"
                            ));
                        }
                    }
                }
                None
            })),
            severity: Severity::Critical,
            title: "App setting contains plaintext secret",
            description: "Application settings containing secrets should \
                          use Key Vault references instead of plaintext values.",
            remediation: Some("Use @Microsoft.KeyVault(...) references for secret app settings."),
        },
        ScanRule {
            cwe_id: "CWE-331",
            resource_type_patterns: &["key_vault_key", "KeyVault/vaults/keys"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let kty = r
                    .properties
                    .get("key")
                    .and_then(|v| v.get("kty"))
                    .and_then(|v| v.as_str());
                match kty {
                    Some("RSA-HSM") | Some("EC-HSM") => None,
                    Some(t) if t.contains("HSM") => None,
                    Some(t) => Some(format!("Key type '{t}' is not HSM-backed")),
                    None => None,
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault key not HSM-backed",
            description: "Software-protected keys are less secure than \
                          HSM-backed keys for high-value cryptographic operations.",
            remediation: Some("Use RSA-HSM or EC-HSM key types for sensitive keys."),
        },
        ScanRule {
            cwe_id: "CWE-330",
            resource_type_patterns: &["key_vault_key", "KeyVault/vaults/keys"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ops = r
                    .properties
                    .get("key")
                    .and_then(|v| v.get("key_ops"))
                    .and_then(|v| v.as_array());
                if let Some(arr) = ops {
                    let ops_count = arr.len();
                    if ops_count > 4 {
                        return Some(format!(
                            "Key has {ops_count} permitted operations (too many)"
                        ));
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "Key Vault key with excessive operations",
            description: "Keys should have minimal permitted operations \
                          following the principle of least privilege.",
            remediation: Some("Restrict key_ops to only the required operations."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secrets_rules_count() {
        let rules = secrets_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ secrets rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_secrets_rules_have_remediation() {
        for rule in &secrets_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
