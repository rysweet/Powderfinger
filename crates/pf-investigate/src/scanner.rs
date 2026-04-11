//! Static analysis scanner — produces investigation findings without an LLM.
//!
//! Applies CWE pattern-matching rules against Azure resources and emits
//! `Finding` structs for every rule that matches.

use pf_agent::context::{AzureResource, Finding};
use pf_types::weakness::Severity;
use tracing::debug;

// ---------------------------------------------------------------------------
// Rule definition
// ---------------------------------------------------------------------------

/// Boxed closure used by [`PropertyCheck::Custom`].
type CustomCheckFn = Box<dyn Fn(&AzureResource) -> Option<String> + Send + Sync>;

/// How a rule inspects the resource properties.
pub enum PropertyCheck {
    /// Property at `key` must equal `expected`; finding if it does NOT.
    Equals {
        key: String,
        expected: serde_json::Value,
    },
    /// Property at `key` must be ≥ `min`; finding if it is below.
    MinNumeric { key: String, min: f64 },
    /// Finding if the property at `key` is missing entirely.
    MustExist { key: String },
    /// Scans all string-valued properties for credential-like patterns.
    CredentialPattern,
    /// Custom predicate for rules that need richer logic.
    Custom(CustomCheckFn),
}

/// A single CWE-based scan rule.
pub struct ScanRule {
    pub cwe_id: &'static str,
    pub resource_type_pattern: &'static str,
    pub check: PropertyCheck,
    pub severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
    pub remediation: Option<&'static str>,
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

/// Static scanner that applies CWE rules to Azure resources.
pub struct StaticScanner {
    rules: Vec<ScanRule>,
}

impl StaticScanner {
    /// Build a scanner pre-loaded with the default rule set.
    pub fn new() -> Self {
        Self {
            rules: default_rules(),
        }
    }

    /// Number of active rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Run every rule against every resource; collect findings.
    pub fn scan(&self, resources: &[AzureResource]) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (idx, resource) in resources.iter().enumerate() {
            for rule in &self.rules {
                if !resource_matches(rule.resource_type_pattern, &resource.resource_type) {
                    continue;
                }

                if let Some(evidence) = evaluate_check(&rule.check, resource) {
                    let id = format!("f-{}-{idx}", rule.cwe_id);
                    debug!(
                        rule_cwe = rule.cwe_id,
                        resource = %resource.resource_id,
                        "rule matched"
                    );
                    findings.push(Finding {
                        id,
                        cwe_id: rule.cwe_id.to_string(),
                        title: rule.title.to_string(),
                        description: rule.description.to_string(),
                        severity: rule.severity.clone(),
                        resource_id: resource.resource_id.clone(),
                        resource_type: resource.resource_type.clone(),
                        evidence,
                        remediation: rule.remediation.map(String::from),
                        confidence: 0.85,
                        agent_name: "static-scanner".to_string(),
                    });
                }
            }
        }
        findings
    }
}

impl Default for StaticScanner {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Rule matching helpers
// ---------------------------------------------------------------------------

/// Match `pattern` against `resource_type`.  A `"*"` pattern matches any type;
/// otherwise we do a case-insensitive contains check.
fn resource_matches(pattern: &str, resource_type: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    resource_type
        .to_lowercase()
        .contains(&pattern.to_lowercase())
}

/// Evaluate a `PropertyCheck` and return evidence text when the rule fires.
fn evaluate_check(check: &PropertyCheck, resource: &AzureResource) -> Option<String> {
    match check {
        PropertyCheck::Equals { key, expected } => {
            match resource.properties.get(key) {
                Some(val) if val == expected => None, // matches — no finding
                Some(val) => Some(format!("{key} is {val}, expected {expected}")),
                None => Some(format!("{key} not set (expected {expected})")),
            }
        }
        PropertyCheck::MinNumeric { key, min } => {
            match resource.properties.get(key).and_then(|v| v.as_f64()) {
                Some(v) if v >= *min => None,
                Some(v) => Some(format!("{key} is {v}, minimum required is {min}")),
                None => Some(format!("{key} not set (minimum {min} required)")),
            }
        }
        PropertyCheck::MustExist { key } => {
            if resource.properties.contains_key(key) {
                None
            } else {
                Some(format!("{key} is not configured"))
            }
        }
        PropertyCheck::CredentialPattern => check_credential_patterns(resource),
        PropertyCheck::Custom(f) => f(resource),
    }
}

const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "secret",
    "apiKey",
    "api_key",
    "connectionString",
    "connection_string",
    "accessKey",
    "access_key",
    "token",
];

fn check_credential_patterns(resource: &AzureResource) -> Option<String> {
    for (key, value) in &resource.properties {
        let k = key.to_lowercase();
        for pattern in CREDENTIAL_KEYS {
            if k.contains(&pattern.to_lowercase())
                && let Some(s) = value.as_str()
                && !s.is_empty()
                && !s.starts_with("${")
                && !s.contains("vault")
            {
                return Some(format!(
                    "property '{key}' looks like a hardcoded credential"
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Default rules
// ---------------------------------------------------------------------------

fn default_rules() -> Vec<ScanRule> {
    vec![
        // CWE-532  Log Exposure — retention too low
        ScanRule {
            cwe_id: "CWE-532",
            resource_type_pattern: "log_analytics_workspace",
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
        // CWE-522  Weak Credentials — soft-delete disabled
        ScanRule {
            cwe_id: "CWE-522",
            resource_type_pattern: "key_vault",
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
        // CWE-522  Weak Credentials — purge protection disabled
        ScanRule {
            cwe_id: "CWE-522",
            resource_type_pattern: "key_vault",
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
        // CWE-284  Improper Access Control — public blob access
        ScanRule {
            cwe_id: "CWE-284",
            resource_type_pattern: "storage_account",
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
        // CWE-311  Missing Encryption — no infrastructure encryption
        ScanRule {
            cwe_id: "CWE-311",
            resource_type_pattern: "storage_account",
            check: PropertyCheck::Equals {
                key: "infrastructure_encryption_enabled".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "Infrastructure encryption not enabled",
            description: "Double encryption at the infrastructure layer \
                          provides defense-in-depth for data at rest.",
            remediation: Some("Enable infrastructure_encryption_enabled on the storage account."),
        },
        // CWE-269  Privilege Escalation — over-privileged role
        ScanRule {
            cwe_id: "CWE-269",
            resource_type_pattern: "role_assignment",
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
        // CWE-200  Information Exposure — HTTPS not enforced
        ScanRule {
            cwe_id: "CWE-200",
            resource_type_pattern: "app_service",
            check: PropertyCheck::Equals {
                key: "httpsOnly".into(),
                expected: serde_json::Value::Bool(true),
            },
            severity: Severity::High,
            title: "App Service allows HTTP traffic",
            description: "Without HTTPS enforcement, traffic may be \
                          intercepted in transit.",
            remediation: Some("Set httpsOnly to true on the App Service."),
        },
        // CWE-918  SSRF — no IP restrictions on function app
        ScanRule {
            cwe_id: "CWE-918",
            resource_type_pattern: "function_app",
            check: PropertyCheck::MustExist {
                key: "ipRestrictions".into(),
            },
            severity: Severity::Medium,
            title: "Function App has no IP restrictions",
            description: "Without IP restrictions a Function App is \
                          reachable from any source, increasing SSRF risk.",
            remediation: Some("Configure ipRestrictions to limit inbound access."),
        },
        // CWE-798  Hardcoded Credentials
        ScanRule {
            cwe_id: "CWE-798",
            resource_type_pattern: "*",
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

#[cfg(test)]
#[path = "scanner_tests.rs"]
mod tests;
