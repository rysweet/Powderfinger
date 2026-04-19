//! Static analysis scanner — produces investigation findings without an LLM.
//!
//! Applies CWE pattern-matching rules against Azure resources and emits
//! `Finding` structs for every rule that matches. Rules are defined in
//! `scanner_rules.rs`.

use crate::scanner_rules;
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
///
/// Cannot derive `Debug` automatically because [`PropertyCheck`] may contain closures.
pub struct ScanRule {
    pub cwe_id: &'static str,
    pub resource_type_patterns: &'static [&'static str],
    pub check: PropertyCheck,
    pub severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
    pub remediation: Option<&'static str>,
}

impl std::fmt::Debug for ScanRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanRule")
            .field("cwe_id", &self.cwe_id)
            .field("severity", &self.severity)
            .field("title", &self.title)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

/// Static scanner that applies CWE rules to Azure resources.
pub struct StaticScanner {
    rules: Vec<ScanRule>,
}

impl std::fmt::Debug for StaticScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticScanner")
            .field("rule_count", &self.rules.len())
            .finish()
    }
}

impl StaticScanner {
    /// Build a scanner pre-loaded with the default rule set.
    pub fn new() -> Self {
        Self {
            rules: scanner_rules::default_rules(),
        }
    }

    /// Number of active rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Run every rule against every resource; collect findings.
    pub fn scan(&self, resources: &[AzureResource]) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut seq = 0u32;

        for (idx, resource) in resources.iter().enumerate() {
            for rule in &self.rules {
                if !rule
                    .resource_type_patterns
                    .iter()
                    .any(|p| resource_matches(p, &resource.resource_type))
                {
                    continue;
                }

                if let Some(evidence) = evaluate_check(&rule.check, resource) {
                    let id = format!("f-{}-{idx}-{seq}", rule.cwe_id);
                    seq += 1;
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
                        attack_techniques: vec![],
                        compliance: vec![],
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
    let rt = resource_type.to_lowercase();
    let pat = pattern.to_lowercase();
    // Direct substring match
    if rt.contains(&pat) {
        return true;
    }
    // Also try without underscores/hyphens (Terraform names vs ARM names)
    let rt_stripped: String = rt
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '/')
        .collect();
    let pat_stripped: String = pat
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '/')
        .collect();
    rt_stripped.contains(&pat_stripped)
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

#[cfg(test)]
#[path = "scanner_tests.rs"]
mod tests;
