//! AWS static scanner — applies CWE rules to AWS resources.

use crate::resource::{AwsResource, Finding};
use crate::rules;
use pf_types::weakness::Severity;
use tracing::debug;

// ---------------------------------------------------------------------------
// Rule definition
// ---------------------------------------------------------------------------

/// Boxed closure used by [`PropertyCheck::Custom`].
type CustomCheckFn = Box<dyn Fn(&AwsResource) -> Option<String> + Send + Sync>;

/// How a rule inspects the resource properties.
pub enum PropertyCheck {
    /// Property at `key` must equal `expected`; finding if it does NOT.
    Equals {
        key: String,
        expected: serde_json::Value,
    },
    /// Property at `key` must be present.
    MustExist { key: String },
    /// Custom predicate for rules needing richer logic.
    Custom(CustomCheckFn),
}

/// A single CWE-based AWS scan rule.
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

/// Static scanner that applies CWE rules to AWS resources.
pub struct AwsScanner {
    rules: Vec<ScanRule>,
}

impl std::fmt::Debug for AwsScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsScanner")
            .field("rule_count", &self.rules.len())
            .finish()
    }
}

impl AwsScanner {
    /// Build a scanner pre-loaded with the default AWS rule set.
    pub fn new() -> Self {
        Self {
            rules: rules::default_rules(),
        }
    }

    /// Number of active rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Run every rule against every resource; collect findings.
    pub fn scan(&self, resources: &[AwsResource]) -> Vec<Finding> {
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
                    let id = format!("aws-{}-{idx}-{seq}", rule.cwe_id);
                    seq += 1;
                    debug!(
                        rule_cwe = rule.cwe_id,
                        resource = %resource.resource_id,
                        "aws rule matched"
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
                        agent_name: "aws-static-scanner".to_string(),
                    });
                }
            }
        }
        findings
    }
}

impl Default for AwsScanner {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Matching helpers
// ---------------------------------------------------------------------------

fn resource_matches(pattern: &str, resource_type: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let rt = resource_type.to_lowercase();
    let pat = pattern.to_lowercase();
    rt.contains(&pat)
}

fn evaluate_check(check: &PropertyCheck, resource: &AwsResource) -> Option<String> {
    match check {
        PropertyCheck::Equals { key, expected } => match resource.properties.get(key) {
            Some(val) if val == expected => None,
            Some(val) => Some(format!("{key} is {val}, expected {expected}")),
            None => Some(format!("{key} not set (expected {expected})")),
        },
        PropertyCheck::MustExist { key } => {
            if resource.properties.contains_key(key) {
                None
            } else {
                Some(format!("{key} is not configured"))
            }
        }
        PropertyCheck::Custom(f) => f(resource),
    }
}

#[cfg(test)]
#[path = "scanner_tests.rs"]
mod tests;
