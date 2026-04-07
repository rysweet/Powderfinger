use serde::{Deserialize, Serialize};

/// A single CWE entry from the MITRE database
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
