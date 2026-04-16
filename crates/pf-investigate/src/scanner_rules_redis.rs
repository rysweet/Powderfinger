//! Scanner rules for Azure Cache for Redis security.
//!
//! Covers CWEs related to transport encryption, credential management,
//! TLS configuration, and data-at-rest protection for Redis Cache instances.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Redis Cache security rules.
pub fn redis_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-523",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let non_ssl = r
                    .properties
                    .get("enableNonSslPort")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if non_ssl {
                    Some("Non-SSL port is enabled — credentials sent in cleartext".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "Redis non-SSL port enabled",
            description: "The non-SSL port (6379) transmits data including \
                          credentials in cleartext, vulnerable to interception.",
            remediation: Some("Set enableNonSslPort to false and use port 6380 (TLS)."),
        },
        ScanRule {
            cwe_id: "CWE-256",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let has_keys = r.properties.contains_key("accessKeys");
                let has_kv_ref = r
                    .properties
                    .get("keyVaultReference")
                    .or_else(|| r.properties.get("linkedServers"))
                    .is_some();
                if has_keys && !has_kv_ref {
                    Some("Access keys exposed without Key Vault integration".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Redis access keys not in Key Vault",
            description: "Access keys stored outside Key Vault risk plaintext \
                          exposure in configuration files and deployment logs.",
            remediation: Some("Store Redis access keys in Azure Key Vault and use references."),
        },
        ScanRule {
            cwe_id: "CWE-255",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auth_disabled = r
                    .properties
                    .get("redisConfiguration")
                    .and_then(|v| v.get("authnotrequired"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("no");
                if auth_disabled == "yes" {
                    Some("Redis authentication is disabled".into())
                } else {
                    None
                }
            })),
            severity: Severity::Critical,
            title: "Redis authentication disabled",
            description: "With authentication disabled any network-reachable \
                          client can read and modify cached data.",
            remediation: Some("Ensure redisConfiguration.authnotrequired is not set to yes."),
        },
        ScanRule {
            cwe_id: "CWE-419",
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
                    Some(format!(
                        "Minimum TLS version is '{tls}' — should be 1.2 or higher"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Redis TLS version below 1.2",
            description: "TLS versions below 1.2 are susceptible to downgrade \
                          attacks and known protocol vulnerabilities.",
            remediation: Some("Set minimumTlsVersion to 1.2."),
        },
        ScanRule {
            cwe_id: "CWE-757",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let tls = r
                    .properties
                    .get("minimumTlsVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tls == "1.0" || tls == "1.1" {
                    Some(format!(
                        "Weak TLS version '{tls}' allows insecure cipher negotiation"
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "Redis allows weak TLS cipher negotiation",
            description: "TLS 1.0/1.1 permit weak cipher suites that can be \
                          exploited via BEAST, POODLE, or similar attacks.",
            remediation: Some("Upgrade minimumTlsVersion to 1.2 to enforce strong cipher suites."),
        },
        ScanRule {
            cwe_id: "CWE-520",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let config = r.properties.get("redisConfiguration");
                let has_maxmemory = config.and_then(|v| v.get("maxmemory-policy")).is_some();
                let has_notify = config
                    .and_then(|v| v.get("notify-keyspace-events"))
                    .is_some();
                if has_maxmemory && has_notify {
                    None
                } else {
                    Some("Redis configuration missing recommended hardening settings".into())
                }
            })),
            severity: Severity::Low,
            title: "Redis configuration not hardened",
            description: "Missing recommended configuration settings such as \
                          maxmemory-policy and keyspace notifications.",
            remediation: Some(
                "Configure maxmemory-policy and notify-keyspace-events in redisConfiguration.",
            ),
        },
        ScanRule {
            cwe_id: "CWE-316",
            resource_type_patterns: &["Cache/Redis", "redis_cache"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let rdb_conn = r
                    .properties
                    .get("redisConfiguration")
                    .and_then(|v| v.get("rdb-storage-connection-string"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let has_backup = r
                    .properties
                    .get("redisConfiguration")
                    .and_then(|v| v.get("rdb-backup-enabled"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("false");
                if has_backup == "true" && !rdb_conn.is_empty() {
                    None
                } else if has_backup == "true" && rdb_conn.is_empty() {
                    Some("RDB backup enabled but no encrypted storage configured".into())
                } else {
                    Some("No encryption at rest — RDB persistence not configured".into())
                }
            })),
            severity: Severity::Medium,
            title: "Redis data not encrypted at rest",
            description: "Without RDB persistence to encrypted storage, cached \
                          data in memory has no at-rest protection.",
            remediation: Some("Enable RDB backup with an encrypted storage connection string."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redis_rule_count() {
        let rules = redis_rules();
        assert!(
            rules.len() >= 7,
            "expected 7+ Redis rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_redis_rules_have_remediation() {
        for rule in &redis_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} ({}) missing remediation",
                rule.cwe_id,
                rule.title
            );
        }
    }

    #[test]
    fn test_redis_unique_cwes() {
        let rules = redis_rules();
        let cwe_ids: std::collections::HashSet<_> = rules.iter().map(|r| r.cwe_id).collect();
        assert!(
            cwe_ids.len() >= 7,
            "expected 7+ unique CWEs, got {}",
            cwe_ids.len()
        );
    }
}
