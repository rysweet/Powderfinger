//! MITRE ATT&CK technique and tactic mapping for findings.
//!
//! Provides a backward-compatible `AttackInfo` view and delegates resolution
//! to [`pf_cwe::attack_techniques_for_cwe`] and [`pf_types::attack`].

use pf_cwe::{attack_techniques_for_cwe, collect_tactics};
use pf_types::attack::AttackTechnique;
use serde::{Deserialize, Serialize};

// Re-export pf-types helpers so existing callers keep working.
pub use pf_types::attack::{technique_tactics, technique_url};

/// ATT&CK attribution attached to a finding / SARIF result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackInfo {
    /// Technique IDs, e.g. `["T1190", "T1078.001"]`.
    pub techniques: Vec<String>,
    /// Human-readable ATT&CK tactic names, e.g. `["Initial Access"]`.
    pub tactics: Vec<String>,
}

impl AttackInfo {
    /// True when no techniques were resolved for the CWE.
    pub fn is_empty(&self) -> bool {
        self.techniques.is_empty() && self.tactics.is_empty()
    }

    /// Build from pre-resolved [`AttackTechnique`] structs (e.g. from `Finding.attack_techniques`).
    pub fn from_techniques(techniques: &[AttackTechnique]) -> Self {
        let ids: Vec<String> = techniques.iter().map(|t| t.id.clone()).collect();
        let tactics = collect_tactics(techniques);
        Self {
            techniques: ids,
            tactics,
        }
    }
}

/// Resolve ATT&CK techniques + tactics for a CWE ID using the embedded catalog.
pub fn attack_for_cwe(cwe_id: &str) -> AttackInfo {
    let techniques = attack_techniques_for_cwe(cwe_id);
    AttackInfo::from_techniques(&techniques)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwe_89_maps_to_initial_access() {
        let a = attack_for_cwe("CWE-89");
        assert!(a.techniques.contains(&"T1190".to_string()));
        assert!(a.tactics.iter().any(|t| t == "Initial Access"));
    }

    #[test]
    fn cwe_79_maps_to_execution() {
        let a = attack_for_cwe("CWE-79");
        assert!(a.techniques.iter().any(|t| t.starts_with("T1059")));
        assert!(a.tactics.iter().any(|t| t == "Execution"));
    }

    #[test]
    fn cwe_798_maps_to_credential_access() {
        let a = attack_for_cwe("CWE-798");
        assert!(a.techniques.iter().any(|t| t.starts_with("T1078")));
        assert!(a.techniques.iter().any(|t| t.starts_with("T1552")));
        assert!(a.tactics.iter().any(|t| t == "Credential Access"));
        assert!(a.tactics.iter().any(|t| t == "Initial Access"));
    }

    #[test]
    fn unknown_cwe_returns_empty() {
        let a = attack_for_cwe("CWE-999999");
        assert!(a.is_empty());
    }

    #[test]
    fn sub_technique_url_has_parent_and_child() {
        assert_eq!(
            technique_url("T1078.001"),
            "https://attack.mitre.org/techniques/T1078/001/"
        );
        assert_eq!(
            technique_url("T1190"),
            "https://attack.mitre.org/techniques/T1190/"
        );
    }

    #[test]
    fn sub_technique_inherits_parent_tactics() {
        let t = technique_tactics("T1078.001");
        assert!(t.contains(&"Initial Access"));
    }

    #[test]
    fn from_techniques_builds_attack_info() {
        let techs = vec![
            AttackTechnique::new("T1190", vec!["Initial Access".into()]),
            AttackTechnique::new("T1059", vec!["Execution".into()]),
        ];
        let info = AttackInfo::from_techniques(&techs);
        assert_eq!(info.techniques, vec!["T1190", "T1059"]);
        assert!(info.tactics.contains(&"Initial Access".to_string()));
        assert!(info.tactics.contains(&"Execution".to_string()));
    }
}
