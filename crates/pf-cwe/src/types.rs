use serde::{Deserialize, Serialize};

/// A single CWE entry from the MITRE database with hierarchy and Azure mappings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CweEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Option<String>,
    pub related_cwes: Vec<String>,
    pub capec_ids: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub detection_methods: Vec<String>,
    pub mitigations: Vec<String>,
    /// Parent CWE in the MITRE hierarchy (e.g., CWE-79's parent is CWE-74).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Direct children in the MITRE hierarchy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<String>,
    /// MITRE category: class, base, variant, or composite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_type: Option<String>,
    /// Security domain: injection, authentication, access-control, crypto, etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Azure resource types relevant to this CWE (from terrain rules).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub azure_resources: Vec<String>,
}

impl CweEntry {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            severity: None,
            related_cwes: Vec::new(),
            capec_ids: Vec::new(),
            mitre_techniques: Vec::new(),
            detection_methods: Vec::new(),
            mitigations: Vec::new(),
            parent_id: None,
            children: Vec::new(),
            cwe_type: None,
            category: None,
            azure_resources: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cwe_entry_creation() {
        let entry = CweEntry::new("CWE-79", "XSS", "Cross-site scripting");
        assert_eq!(entry.id, "CWE-79");
    }

    #[test]
    fn test_cwe_serialization() {
        let entry = CweEntry::new("CWE-89", "SQL Injection", "SQL injection vulnerability");
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: CweEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, entry.id);
    }
}
