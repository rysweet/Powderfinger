pub mod identity;
pub mod network;
pub mod rbac;
pub mod resource;

use crate::types::{Finding, LogEntry};
use pf_types::Severity;

/// A detection rule that evaluates log entries and emits findings.
pub trait DetectionRule: Send + Sync {
    fn id(&self) -> &str;
    fn title(&self) -> &str;
    fn description(&self) -> &str;
    fn severity(&self) -> Severity;
    fn mitre_techniques(&self) -> Vec<String>;
    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding>;
}

/// Returns all built-in detection rules.
pub fn all_rules() -> Vec<Box<dyn DetectionRule>> {
    let mut rules: Vec<Box<dyn DetectionRule>> = Vec::new();
    rules.extend(identity::rules());
    rules.extend(rbac::rules());
    rules.extend(resource::rules());
    rules.extend(network::rules());
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_rules_count() {
        let rules = all_rules();
        assert!(
            rules.len() >= 20,
            "expected >= 20 rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_all_rules_unique_ids() {
        let rules = all_rules();
        let mut ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
        ids.sort();
        let before = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), before, "duplicate rule IDs found");
    }

    #[test]
    fn test_all_rules_have_mitre() {
        for rule in all_rules() {
            assert!(
                !rule.mitre_techniques().is_empty(),
                "rule {} has no MITRE techniques",
                rule.id()
            );
        }
    }

    #[test]
    fn test_empty_logs_no_findings() {
        for rule in all_rules() {
            let findings = rule.evaluate(&[]);
            assert!(
                findings.is_empty(),
                "rule {} fired on empty logs",
                rule.id()
            );
        }
    }
}
