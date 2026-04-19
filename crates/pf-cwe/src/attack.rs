//! CWE-to-ATT&CK technique resolution using the embedded catalog.
//!
//! Looks up `mitre_techniques` from [`CweEntry`] and resolves each into a
//! structured [`AttackTechnique`] with tactics and URL.

use crate::embedded_catalog;
use pf_types::attack::{AttackTechnique, resolve_techniques};

/// Resolve ATT&CK techniques for a CWE ID using the embedded catalog.
///
/// Returns an empty vec for unknown CWE IDs.
pub fn attack_techniques_for_cwe(cwe_id: &str) -> Vec<AttackTechnique> {
    let catalog = embedded_catalog();
    let technique_ids: Vec<String> = catalog
        .get(cwe_id)
        .map(|e| e.mitre_techniques.clone())
        .unwrap_or_default();
    resolve_techniques(&technique_ids)
}

/// Collect unique tactic names from a slice of techniques.
pub fn collect_tactics(techniques: &[AttackTechnique]) -> Vec<String> {
    let mut tactics = Vec::new();
    for t in techniques {
        for tac in &t.tactics {
            if !tactics.contains(tac) {
                tactics.push(tac.clone());
            }
        }
    }
    tactics
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwe_89_resolves_techniques() {
        let techs = attack_techniques_for_cwe("CWE-89");
        assert!(!techs.is_empty());
        assert!(techs.iter().any(|t| t.id == "T1190"));
        let tactics = collect_tactics(&techs);
        assert!(tactics.contains(&"Initial Access".to_string()));
    }

    #[test]
    fn cwe_79_resolves_to_execution() {
        let techs = attack_techniques_for_cwe("CWE-79");
        assert!(techs.iter().any(|t| t.id.starts_with("T1059")));
        let tactics = collect_tactics(&techs);
        assert!(tactics.contains(&"Execution".to_string()));
    }

    #[test]
    fn cwe_798_has_multiple_techniques() {
        let techs = attack_techniques_for_cwe("CWE-798");
        assert!(techs.iter().any(|t| t.id.starts_with("T1078")));
        assert!(techs.iter().any(|t| t.id.starts_with("T1552")));
        let tactics = collect_tactics(&techs);
        assert!(tactics.contains(&"Credential Access".to_string()));
        assert!(tactics.contains(&"Initial Access".to_string()));
    }

    #[test]
    fn unknown_cwe_returns_empty() {
        let techs = attack_techniques_for_cwe("CWE-999999");
        assert!(techs.is_empty());
        assert!(collect_tactics(&techs).is_empty());
    }

    #[test]
    fn collect_tactics_deduplicates() {
        let techs = vec![
            AttackTechnique::new("T1190", vec!["Initial Access".into()]),
            AttackTechnique::new("T1566", vec!["Initial Access".into()]),
        ];
        let tactics = collect_tactics(&techs);
        assert_eq!(tactics.len(), 1);
    }
}
