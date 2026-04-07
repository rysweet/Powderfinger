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

    /// Returns an iterator over all entries in the catalog.
    pub fn all_entries(&self) -> impl Iterator<Item = &CweEntry> {
        self.entries.values()
    }

    /// Groups catalog entries into security categories based on name/description keywords.
    ///
    /// Categories: `injection`, `authentication`, `access-control`, `crypto`,
    /// `info-exposure`, `resource-management`, `web-security`, `file-handling`, `other`.
    pub fn categories(&self) -> HashMap<String, Vec<&CweEntry>> {
        let mut result: HashMap<String, Vec<&CweEntry>> = HashMap::new();
        for entry in self.entries.values() {
            let cat = categorize_entry(entry);
            result.entry(cat).or_default().push(entry);
        }
        result
    }
}

/// Classify a CWE entry into a security category using keyword matching.
fn categorize_entry(entry: &CweEntry) -> String {
    let text = format!("{} {}", entry.name, entry.description).to_lowercase();

    if text.contains("injection")
        || text.contains("scripting")
        || text.contains("xml external entity")
        || text.contains("formula element")
        || text.contains("code generation")
        || text.contains("deserializ")
    {
        return "injection".into();
    }
    if text.contains("authentication") || text.contains("credential") || text.contains("session") {
        return "authentication".into();
    }
    if text.contains("access control")
        || text.contains("authorization")
        || text.contains("privilege")
        || text.contains("permission")
    {
        return "access-control".into();
    }
    if text.contains("encrypt") || text.contains("cryptograph") || text.contains("cleartext") {
        return "crypto".into();
    }
    if text.contains("information")
        || text.contains("exposure")
        || text.contains("log")
        || text.contains("sensitive")
    {
        return "info-exposure".into();
    }
    if text.contains("resource") || text.contains("allocation") || text.contains("consumption") {
        return "resource-management".into();
    }
    if text.contains("request forgery")
        || text.contains("cross-domain")
        || text.contains("clickjack")
        || text.contains("rendered ui")
        || text.contains("upload")
    {
        return "web-security".into();
    }
    "other".into()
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
