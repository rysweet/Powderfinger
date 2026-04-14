//! Scanner rules for Azure Cache for Redis security misconfigurations.
//!
//! Covers CWEs related to encryption, access control, network exposure,
//! and configuration security for Redis Cache instances.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Redis Cache security rules.
pub fn cache_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-319",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let non_ssl = r
                    .properties
                    .get("enableNonSslPort")
                    .and_then(|v| v.as_bool());
                match non_ssl {
                    Some(true) => Some("Redis non-SSL port (6379) is enabled".into()),
                    _ => None,
                }
            })),
            severity: Severity::High,
            title: "Redis Cache non-SSL port enabled",
            description: "The non-SSL port transmits data in cleartext, \
                          exposing cached data and credentials.",
            remediation: Some("Disable the non-SSL port (enableNonSslPort=false)."),
        },
        ScanRule {
            cwe_id: "CWE-326",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.2" || tls == "1.3" {
                    None
                } else {
                    Some(format!("Redis TLS version is '{tls}', expected 1.2+"))
                }
            })),
            severity: Severity::High,
            title: "Redis Cache weak TLS version",
            description: "TLS versions below 1.2 have known cryptographic \
                          weaknesses enabling data interception.",
            remediation: Some("Set minimumTlsVersion to 1.2."),
        },
        ScanRule {
            cwe_id: "CWE-668",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public == "Disabled" {
                    None
                } else {
                    Some("Redis Cache allows public network access".into())
                }
            })),
            severity: Severity::High,
            title: "Redis Cache public network access enabled",
            description: "Public network access exposes the cache to \
                          internet-based credential stuffing attacks.",
            remediation: Some("Disable public network access; use Private Endpoints."),
        },
        ScanRule {
            cwe_id: "CWE-16",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let config = r.properties.get("redisConfiguration");
                let maxmemory = config
                    .and_then(|c| c.get("maxmemory-policy"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if maxmemory == "noeviction" || maxmemory.is_empty() {
                    Some("Redis maxmemory-policy may cause out-of-memory errors".into())
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Redis Cache maxmemory-policy not configured",
            description: "Without a proper eviction policy, Redis may reject \
                          writes when memory is full, causing application failures.",
            remediation: Some("Set maxmemory-policy to an appropriate eviction strategy."),
        },
        ScanRule {
            cwe_id: "CWE-308",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let aad = r
                    .properties
                    .get("redisConfiguration")
                    .and_then(|c| c.get("aad-enabled"))
                    .and_then(|v| v.as_str());
                match aad {
                    Some("true") | Some("True") => None,
                    _ => Some("Redis not using Azure AD authentication".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Redis Cache not using Azure AD auth",
            description: "Access key authentication is single-factor and \
                          cannot leverage Conditional Access or MFA.",
            remediation: Some("Enable Azure AD authentication for Redis Cache."),
        },
        ScanRule {
            cwe_id: "CWE-525",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sku == "Basic" {
                    Some("Basic tier has no SLA or replication — data loss risk".into())
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "Redis Cache uses Basic tier",
            description: "Basic tier provides no replication or SLA, risking \
                          cached data loss and session exposure.",
            remediation: Some("Upgrade to Standard or Premium tier for replication."),
        },
        ScanRule {
            cwe_id: "CWE-922",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let firewall = r.properties.get("firewallRules").and_then(|v| v.as_array());
                let public = r
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                if public != "Disabled" && firewall.is_none_or(|f| f.is_empty()) {
                    Some("Redis has no firewall rules and allows public access".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Redis Cache has no firewall rules",
            description: "Without firewall rules, the Redis cache accepts \
                          connections from any IP address.",
            remediation: Some("Add firewall rules or disable public network access."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_rule_count() {
        let rules = cache_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ cache rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_cache_rules_have_remediation() {
        for rule in &cache_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_cache_unique_cwes() {
        let rules = cache_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 6,
            "expected 6+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
