//! Scanner rules for Azure API Management security configuration.
//!
//! Covers CWEs related to input validation, secret exposure, subscription
//! enforcement, protocol security, client certificates, headers, VNet
//! integration, and management authentication.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// API Management service security rules.
pub fn apim_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-20",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let has_constraint = r
                    .properties
                    .get("apiVersionConstraint")
                    .and_then(|v| v.get("minApiVersion"))
                    .is_some();
                let has_protocols = r.properties.contains_key("protocols");
                if has_constraint && has_protocols {
                    None
                } else {
                    Some("No API version constraint or protocol validation configured".into())
                }
            })),
            severity: Severity::High,
            title: "APIM has no request validation policy",
            description: "Without version constraints or protocol validation, \
                          the gateway accepts improperly formed requests.",
            remediation: Some(
                "Set apiVersionConstraint.minApiVersion and configure protocol validation.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-497",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vals = r.properties.get("namedValues").and_then(|v| v.as_array());
                match vals {
                    Some(arr) => {
                        let plain = arr
                            .iter()
                            .any(|nv| !nv.get("secret").and_then(|v| v.as_bool()).unwrap_or(false));
                        if plain {
                            Some("Named values stored in plain text (secret=false)".into())
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            })),
            severity: Severity::High,
            title: "APIM named values stored in plain text",
            description: "Named values not marked as secret expose sensitive \
                          system information to unauthorized actors.",
            remediation: Some("Mark named values as secret or store them in Key Vault."),
        },
        ScanRule {
            cwe_id: "CWE-425",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let required = r
                    .properties
                    .get("subscriptionRequired")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if required {
                    None
                } else {
                    Some("Subscription key not required at service level".into())
                }
            })),
            severity: Severity::High,
            title: "APIM does not require subscription key",
            description: "Without subscription keys, APIs are directly accessible \
                          enabling forced browsing to unprotected endpoints.",
            remediation: Some("Set subscriptionRequired to true at the service level."),
        },
        ScanRule {
            cwe_id: "CWE-598",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let url = r
                    .properties
                    .get("gatewayUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if url.starts_with("http://") {
                    Some(format!("Gateway URL uses HTTP: {url}"))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "APIM backend protocol allows HTTP",
            description: "GET requests with sensitive query strings are exposed \
                          in transit when the gateway uses plain HTTP.",
            remediation: Some("Configure gatewayUrl to use HTTPS exclusively."),
        },
        ScanRule {
            cwe_id: "CWE-639",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let mode = r
                    .properties
                    .get("clientCertificateMode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                if mode == "Required" {
                    None
                } else {
                    Some(format!("clientCertificateMode is '{mode}', not Required"))
                }
            })),
            severity: Severity::Medium,
            title: "APIM does not require client certificates",
            description: "Without mandatory client certificates, authorization \
                          can be bypassed through user-controlled API keys.",
            remediation: Some("Set clientCertificateMode to Required on the gateway."),
        },
        ScanRule {
            cwe_id: "CWE-644",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let configs = r
                    .properties
                    .get("hostnameConfigurations")
                    .and_then(|v| v.as_array());
                match configs {
                    Some(arr) if !arr.is_empty() => None,
                    _ => Some("No custom hostname configurations — using defaults".into()),
                }
            })),
            severity: Severity::Medium,
            title: "APIM using default hostname configuration",
            description: "Default hostname configurations do not validate custom \
                          HTTP headers and may leak internal routing info.",
            remediation: Some(
                "Configure custom hostnameConfigurations with validated certificates.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-829",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let vnet = r
                    .properties
                    .get("virtualNetworkType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                if vnet == "None" || vnet.is_empty() {
                    Some(format!("virtualNetworkType is '{vnet}'"))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "APIM not integrated with virtual network",
            description: "Without VNet integration, the service includes \
                          functionality reachable from untrusted networks.",
            remediation: Some("Set virtualNetworkType to Internal or External with NSG rules."),
        },
        ScanRule {
            cwe_id: "CWE-916",
            resource_type_patterns: &["ApiManagement/service", "api_management"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let portal = r
                    .properties
                    .get("portalUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let has_restrictions = r
                    .properties
                    .get("tenantAccess")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if !portal.is_empty() && has_restrictions {
                    Some("Management portal accessible without access restrictions".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "APIM management API uses basic authentication",
            description: "Management API access without restrictions allows \
                          brute-force attacks with minimal computational effort.",
            remediation: Some("Disable direct tenant access and require AAD authentication."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apim_rule_count() {
        let rules = apim_rules();
        assert!(
            rules.len() >= 8,
            "expected 8+ apim rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_apim_rules_have_remediation() {
        for rule in &apim_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_apim_unique_cwes() {
        let rules = apim_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 8,
            "expected 8+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
