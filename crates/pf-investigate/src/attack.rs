//! MITRE ATT&CK technique and tactic mapping for findings.
//!
//! Resolves `AttackInfo { techniques, tactics }` for a CWE ID by:
//!   1. Reading `mitre_techniques` from the embedded `pf_cwe` catalog.
//!   2. Mapping each technique (and its sub-technique parent) to one or more
//!      ATT&CK tactics via a curated static lookup.
//!
//! The tactic lookup covers the techniques referenced by the embedded CWE
//! catalog. Unknown techniques are still emitted (so callers never lose
//! data), just without tactics — callers can treat absence as "unmapped".

use pf_cwe::embedded_catalog;
use serde::{Deserialize, Serialize};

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
}

/// Resolve ATT&CK techniques + tactics for a CWE ID using the embedded catalog.
pub fn attack_for_cwe(cwe_id: &str) -> AttackInfo {
    let catalog = embedded_catalog();
    let techniques: Vec<String> = catalog
        .get(cwe_id)
        .map(|e| e.mitre_techniques.clone())
        .unwrap_or_default();

    let mut tactics: Vec<String> = Vec::new();
    for t in &techniques {
        for tac in technique_tactics(t) {
            if !tactics.iter().any(|x| x == *tac) {
                tactics.push((*tac).to_string());
            }
        }
    }
    AttackInfo {
        techniques,
        tactics,
    }
}

/// Build the `attack.mitre.org` URL for a technique ID (handles sub-techniques).
pub fn technique_url(tid: &str) -> String {
    match tid.split_once('.') {
        Some((base, sub)) => format!("https://attack.mitre.org/techniques/{base}/{sub}/"),
        None => format!("https://attack.mitre.org/techniques/{tid}/"),
    }
}

/// Map a technique ID (or its base technique for sub-techniques) to ATT&CK tactics.
///
/// The returned slice is empty for techniques not covered by the lookup —
/// this keeps the function total and predictable.
pub fn technique_tactics(tid: &str) -> &'static [&'static str] {
    let base = tid.split('.').next().unwrap_or(tid);
    match base {
        // Initial Access
        "T1190" => &["Initial Access"],
        "T1133" => &["Initial Access", "Persistence"],
        "T1566" => &["Initial Access"],
        "T1189" => &["Initial Access"],
        "T1195" => &["Initial Access"],
        "T1199" => &["Initial Access"],
        // Execution
        "T1059" => &["Execution"],
        "T1203" => &["Execution"],
        "T1609" => &["Execution"],
        "T1610" => &["Execution"],
        // Persistence
        "T1136" => &["Persistence"],
        "T1098" => &["Persistence", "Privilege Escalation"],
        "T1525" => &["Persistence"],
        "T1554" => &["Persistence"],
        // Privilege Escalation
        "T1548" => &["Privilege Escalation", "Defense Evasion"],
        "T1068" => &["Privilege Escalation"],
        "T1611" => &["Privilege Escalation"],
        // Defense Evasion
        "T1562" => &["Defense Evasion"],
        "T1070" => &["Defense Evasion"],
        "T1222" => &["Defense Evasion"],
        "T1036" => &["Defense Evasion"],
        "T1600" => &["Defense Evasion"],
        "T1027" => &["Defense Evasion"],
        // Credential Access
        "T1552" => &["Credential Access"],
        "T1110" => &["Credential Access"],
        "T1003" => &["Credential Access"],
        "T1555" => &["Credential Access"],
        "T1212" => &["Credential Access"],
        "T1539" => &["Credential Access"],
        "T1550" => &["Defense Evasion", "Lateral Movement"],
        // Credential Access / Initial Access / Persistence / Privilege Escalation / Defense Evasion
        "T1078" => &[
            "Initial Access",
            "Persistence",
            "Privilege Escalation",
            "Defense Evasion",
        ],
        // Discovery
        "T1082" => &["Discovery"],
        "T1087" => &["Discovery"],
        "T1526" => &["Discovery"],
        "T1046" => &["Discovery"],
        "T1580" => &["Discovery"],
        // Lateral Movement
        "T1021" => &["Lateral Movement"],
        "T1210" => &["Lateral Movement"],
        // Collection
        "T1213" => &["Collection"],
        "T1530" => &["Collection"],
        "T1560" => &["Collection"],
        // Command and Control
        "T1071" => &["Command and Control"],
        "T1090" => &["Command and Control"],
        "T1572" => &["Command and Control"],
        "T1573" => &["Command and Control"],
        "T1557" => &["Credential Access", "Collection"],
        "T1040" => &["Credential Access", "Discovery"],
        // Exfiltration
        "T1567" => &["Exfiltration"],
        "T1048" => &["Exfiltration"],
        // Impact
        "T1485" => &["Impact"],
        "T1486" => &["Impact"],
        "T1489" => &["Impact"],
        "T1496" => &["Impact"],
        "T1498" => &["Impact"],
        "T1499" => &["Impact"],
        "T1531" => &["Impact"],
        "T1565" => &["Impact"],
        _ => &[],
    }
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
        // CWE-79 uses T1059.007 in the embedded catalog.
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
        // T1078.001 has no direct entry — should fall back to T1078 tactics.
        let t = technique_tactics("T1078.001");
        assert!(t.contains(&"Initial Access"));
    }
}
