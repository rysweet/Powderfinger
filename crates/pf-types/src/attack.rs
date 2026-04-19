//! MITRE ATT&CK technique types for annotating findings and killchain steps.

use serde::{Deserialize, Serialize};

/// A resolved MITRE ATT&CK technique with its associated tactics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackTechnique {
    /// Technique ID, e.g. `"T1190"` or sub-technique `"T1078.001"`.
    pub id: String,
    /// Human-readable tactic names, e.g. `["Initial Access"]`.
    pub tactics: Vec<String>,
    /// Link to attack.mitre.org page.
    pub url: String,
}

impl AttackTechnique {
    /// Build a technique from an ID and its associated tactic names.
    pub fn new(id: impl Into<String>, tactics: Vec<String>) -> Self {
        let id = id.into();
        let url = technique_url(&id);
        Self { id, tactics, url }
    }
}

/// Build the `attack.mitre.org` URL for a technique ID (handles sub-techniques).
pub fn technique_url(tid: &str) -> String {
    match tid.split_once('.') {
        Some((base, sub)) => format!("https://attack.mitre.org/techniques/{base}/{sub}/"),
        None => format!("https://attack.mitre.org/techniques/{tid}/"),
    }
}

/// Map a technique ID (or its base technique for sub-techniques) to ATT&CK tactic names.
///
/// Returns an empty slice for techniques not in the lookup — callers should treat
/// absence as "unmapped" rather than an error.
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

/// Resolve a list of technique ID strings into structured [`AttackTechnique`] values.
pub fn resolve_techniques(technique_ids: &[String]) -> Vec<AttackTechnique> {
    technique_ids
        .iter()
        .map(|id| {
            let tactics = technique_tactics(id)
                .iter()
                .map(|t| (*t).to_string())
                .collect();
            AttackTechnique::new(id.clone(), tactics)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_new_builds_url() {
        let t = AttackTechnique::new("T1190", vec!["Initial Access".into()]);
        assert_eq!(t.url, "https://attack.mitre.org/techniques/T1190/");
    }

    #[test]
    fn sub_technique_url() {
        assert_eq!(
            technique_url("T1078.001"),
            "https://attack.mitre.org/techniques/T1078/001/"
        );
    }

    #[test]
    fn sub_technique_inherits_parent_tactics() {
        let t = technique_tactics("T1078.001");
        assert!(t.contains(&"Initial Access"));
        assert!(t.contains(&"Defense Evasion"));
    }

    #[test]
    fn unknown_technique_returns_empty() {
        assert!(technique_tactics("T9999").is_empty());
    }

    #[test]
    fn resolve_techniques_builds_structs() {
        let ids = vec!["T1190".into(), "T1078.001".into()];
        let techs = resolve_techniques(&ids);
        assert_eq!(techs.len(), 2);
        assert_eq!(techs[0].id, "T1190");
        assert!(techs[0].tactics.contains(&"Initial Access".to_string()));
        assert_eq!(techs[1].id, "T1078.001");
        assert!(techs[1].url.contains("/T1078/001/"));
    }

    #[test]
    fn serde_roundtrip() {
        let t = AttackTechnique::new("T1190", vec!["Initial Access".into()]);
        let json = serde_json::to_string(&t).unwrap();
        let deser: AttackTechnique = serde_json::from_str(&json).unwrap();
        assert_eq!(deser, t);
    }
}
