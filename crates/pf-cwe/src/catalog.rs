use crate::types::CweEntry;
use std::collections::HashMap;

/// In-memory CWE catalog loaded from the knowledge graph JSON
pub struct CweCatalog {
    entries: HashMap<String, CweEntry>,
}

impl CweCatalog {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn load_from_json(json_data: &str) -> Result<Self, serde_json::Error> {
        let entries: Vec<CweEntry> = serde_json::from_str(json_data)?;
        let mut catalog = Self::new();
        for entry in entries {
            catalog.entries.insert(entry.id.clone(), entry);
        }
        Ok(catalog)
    }

    pub fn get(&self, cwe_id: &str) -> Option<&CweEntry> {
        self.entries.get(cwe_id)
    }

    pub fn insert(&mut self, entry: CweEntry) {
        self.entries.insert(entry.id.clone(), entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn all_ids(&self) -> Vec<&String> {
        self.entries.keys().collect()
    }
}

impl Default for CweCatalog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_catalog_insert_and_get() {
        let mut catalog = CweCatalog::new();
        catalog.insert(CweEntry::new("CWE-79", "XSS", "Cross-site scripting"));
        assert_eq!(catalog.len(), 1);
        assert!(catalog.get("CWE-79").is_some());
        assert!(catalog.get("CWE-999").is_none());
    }

    #[test]
    fn test_catalog_from_json() {
        let json = r#"[{"id":"CWE-79","name":"XSS","description":"test","severity":null,"related_cwes":[],"capec_ids":[],"mitre_techniques":[],"detection_methods":[],"mitigations":[]}]"#;
        let catalog = CweCatalog::load_from_json(json).unwrap();
        assert_eq!(catalog.len(), 1);
    }
}
