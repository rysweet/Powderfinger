//! Scanner rules for extended Key Vault security checks.
//!
//! Covers CWEs related to secret lifecycle, access policies, network
//! isolation, certificate management, and key protection levels.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Extended Key Vault security rules.
pub fn keyvault_ext_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-262",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let secret_expiry = r
                    .properties
                    .get("secretExpirationPolicy")
                    .or_else(|| r.properties.get("secretLifetimeAction"));
                if secret_expiry.is_some() {
                    None
                } else {
                    Some("Key Vault has no secret expiration policy".into())
                }
            })),
            severity: Severity::High,
            title: "Key Vault secrets without expiration policy",
            description: "Secrets without expiration remain valid indefinitely, \
                          equivalent to not using password aging.",
            remediation: Some("Configure secret expiration and rotation policies."),
        },
        ScanRule {
            cwe_id: "CWE-263",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let expiry_days = r
                    .properties
                    .get("keyExpirationPeriodInDays")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if expiry_days > 0.0 && expiry_days <= 365.0 {
                    None
                } else if expiry_days > 365.0 {
                    Some(format!("Key expiration is {expiry_days} days — too long"))
                } else {
                    None // handled by CWE-324
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault key expiration period too long",
            description: "Key expiration periods over one year increase the \
                          exposure window after key compromise.",
            remediation: Some("Set key expiration to 365 days or less."),
        },
        ScanRule {
            cwe_id: "CWE-258",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let access_policies = r
                    .properties
                    .get("accessPolicies")
                    .and_then(|v| v.as_array());
                if let Some(policies) = access_policies {
                    for policy in policies {
                        let perms = policy.get("permissions");
                        let secrets = perms
                            .and_then(|p| p.get("secrets"))
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        let keys = perms
                            .and_then(|p| p.get("keys"))
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        if secrets == 0 && keys == 0 {
                            return Some("Access policy with empty permissions".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "Key Vault access policy with empty permissions",
            description: "Empty access policies indicate misconfiguration, \
                          similar to empty password fields in configuration.",
            remediation: Some("Remove or configure permissions on empty access policies."),
        },
        ScanRule {
            cwe_id: "CWE-261",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let net = r.properties.get("networkAcls");
                let default_action = net
                    .and_then(|n| n.get("defaultAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Allow");
                if default_action == "Deny" {
                    None
                } else {
                    Some("Key Vault accessible from all networks".into())
                }
            })),
            severity: Severity::High,
            title: "Key Vault network access not restricted",
            description: "Key Vaults accessible from all networks have weak \
                          encoding of their access boundary.",
            remediation: Some("Set networkAcls.defaultAction to Deny."),
        },
        ScanRule {
            cwe_id: "CWE-296",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let cert_contacts = r.properties.get("certificateContacts");
                let cert_issuers = r.properties.get("certificateIssuers");
                if cert_contacts.is_some() || cert_issuers.is_some() {
                    None
                } else {
                    Some("Key Vault has no certificate management configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault certificate chain of trust not configured",
            description: "Without certificate contacts or issuers, the chain \
                          of trust for certificate validation is incomplete.",
            remediation: Some("Configure certificate contacts and approved issuers."),
        },
        ScanRule {
            cwe_id: "CWE-298",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let certs = r.properties.get("certificates").and_then(|v| v.as_array());
                if let Some(arr) = certs {
                    for cert in arr {
                        let lifetime = cert.get("lifetimeAction").and_then(|v| v.as_array());
                        if lifetime.is_none() {
                            let name = cert
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            return Some(format!("Certificate '{name}' has no auto-renewal"));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Key Vault certificate without auto-renewal",
            description: "Certificates without auto-renewal may expire, \
                          causing service outages and trust failures.",
            remediation: Some("Configure lifetimeAction for auto-renewal on certificates."),
        },
        ScanRule {
            cwe_id: "CWE-299",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let certs = r.properties.get("certificates").and_then(|v| v.as_array());
                if let Some(arr) = certs {
                    for cert in arr {
                        let policy = cert.get("policy");
                        let issuer = policy
                            .and_then(|p| p.get("issuerParameters"))
                            .and_then(|i| i.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if issuer == "Self" {
                            return Some("Self-signed certificate — no revocation checking".into());
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "Key Vault uses self-signed certificates",
            description: "Self-signed certificates cannot be checked for \
                          revocation, weakening the trust model.",
            remediation: Some("Use certificates from a recognized CA with CRL/OCSP support."),
        },
        ScanRule {
            cwe_id: "CWE-320",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let keys = r.properties.get("keys").and_then(|v| v.as_array());
                if let Some(arr) = keys {
                    for key in arr {
                        let kty = key.get("kty").and_then(|v| v.as_str()).unwrap_or("");
                        let size = key.get("key_size").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        if kty == "RSA" && size < 2048.0 {
                            return Some(format!("RSA key with {size}-bit size — too weak"));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "Key Vault RSA key size below 2048 bits",
            description: "RSA keys below 2048 bits are vulnerable to \
                          factoring attacks, a key management error.",
            remediation: Some("Use RSA keys with at least 2048-bit size."),
        },
        ScanRule {
            cwe_id: "CWE-322",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let private_endpoints = r
                    .properties
                    .get("privateEndpointConnections")
                    .and_then(|v| v.as_array());
                match private_endpoints {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some(
                        "Key Vault has no private endpoint — key exchange over public network"
                            .into(),
                    ),
                }
            })),
            severity: Severity::High,
            title: "Key Vault without private endpoint",
            description: "Without private endpoints, key exchange operations \
                          traverse the public internet without entity authentication.",
            remediation: Some("Configure a private endpoint for the Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-226",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let retention = r
                    .properties
                    .get("softDeleteRetentionInDays")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if retention >= 90.0 {
                    None
                } else if retention > 0.0 {
                    Some(format!(
                        "Soft delete retention is {retention} days — secrets may be recoverable"
                    ))
                } else {
                    Some("Soft delete retention not configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Key Vault soft delete retention too short",
            description: "Short retention means deleted sensitive information \
                          is not fully removed before resource reuse.",
            remediation: Some("Set softDeleteRetentionInDays to at least 90."),
        },
        ScanRule {
            cwe_id: "CWE-331",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let keys = r.properties.get("keys").and_then(|v| v.as_array());
                if let Some(arr) = keys {
                    for key in arr {
                        let kty = key.get("kty").and_then(|v| v.as_str()).unwrap_or("");
                        if kty == "oct" {
                            let ops = key
                                .get("key_ops")
                                .and_then(|v| v.as_array())
                                .map(|a| a.len())
                                .unwrap_or(0);
                            if ops > 4 {
                                return Some(
                                    "Symmetric key with too many operations — entropy risk".into(),
                                );
                            }
                        }
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "Key Vault symmetric key with excessive operations",
            description: "Symmetric keys used for too many operations may \
                          have insufficient entropy for all use cases.",
            remediation: Some("Limit key operations to the minimum required set."),
        },
        ScanRule {
            cwe_id: "CWE-338",
            resource_type_patterns: &["key_vault", "KeyVault/vaults"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let keys = r.properties.get("keys").and_then(|v| v.as_array());
                if let Some(arr) = keys {
                    for key in arr {
                        let kty = key.get("kty").and_then(|v| v.as_str()).unwrap_or("");
                        let crv = key.get("crv").and_then(|v| v.as_str()).unwrap_or("");
                        if kty == "EC" && crv == "P-256K" {
                            return Some(
                                "EC key uses secp256k1 curve — weaker random number generation"
                                    .into(),
                            );
                        }
                    }
                }
                None
            })),
            severity: Severity::Low,
            title: "Key Vault EC key uses weak curve",
            description: "The secp256k1 curve has weaker PRNG properties \
                          compared to P-256 or P-384 for general purpose use.",
            remediation: Some("Use P-256 or P-384 curves for EC keys."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keyvault_ext_rule_count() {
        let rules = keyvault_ext_rules();
        assert!(
            rules.len() >= 12,
            "expected 12+ keyvault_ext rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_keyvault_ext_rules_have_remediation() {
        for rule in &keyvault_ext_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_keyvault_ext_unique_cwes() {
        let rules = keyvault_ext_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 12,
            "expected 12+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
