use crate::types::CweEntry;
use std::collections::HashMap;

/// In-memory CWE catalog loaded from the knowledge graph JSON
#[derive(Debug, Clone)]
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

    /// Merge additional CWE entries from a JSON array string.
    pub fn merge_json(&mut self, json_data: &str) -> Result<(), serde_json::Error> {
        let entries: Vec<CweEntry> = serde_json::from_str(json_data)?;
        for entry in entries {
            self.entries.insert(entry.id.clone(), entry);
        }
        Ok(())
    }

    pub fn get(&self, cwe_id: &str) -> Option<&CweEntry> {
        self.entries.get(cwe_id)
    }

    pub fn get_mut(&mut self, cwe_id: &str) -> Option<&mut CweEntry> {
        self.entries.get_mut(cwe_id)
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
        || text.contains("neutralization")
        || text.contains("eval")
    {
        return "injection".into();
    }
    if text.contains("authentication")
        || text.contains("credential")
        || text.contains("session")
        || text.contains("password")
        || text.contains("single-factor")
    {
        return "authentication".into();
    }
    if text.contains("access control")
        || text.contains("authorization")
        || text.contains("privilege")
        || text.contains("permission")
    {
        return "access-control".into();
    }
    if text.contains("encrypt")
        || text.contains("cryptograph")
        || text.contains("cleartext")
        || text.contains("hash")
        || text.contains("random")
        || text.contains("entropy")
        || text.contains("signature")
    {
        return "crypto".into();
    }
    if text.contains("information")
        || text.contains("exposure")
        || text.contains("log")
        || text.contains("sensitive")
        || text.contains("debug")
    {
        return "info-exposure".into();
    }
    if text.contains("resource")
        || text.contains("allocation")
        || text.contains("consumption")
        || text.contains("denial of service")
        || text.contains("rate")
    {
        return "resource-management".into();
    }
    if text.contains("request forgery")
        || text.contains("cross-domain")
        || text.contains("clickjack")
        || text.contains("rendered ui")
        || text.contains("upload")
        || text.contains("cors")
        || text.contains("cookie")
        || text.contains("csrf")
    {
        return "web-security".into();
    }
    if text.contains("buffer")
        || text.contains("overflow")
        || text.contains("memory")
        || text.contains("pointer")
        || text.contains("bounds")
        || text.contains("integer")
    {
        return "memory-safety".into();
    }
    if text.contains("path traversal")
        || text.contains("directory")
        || text.contains("file name")
        || text.contains("file path")
    {
        return "file-handling".into();
    }
    if text.contains("race condition") || text.contains("concurrent") || text.contains("toctou") {
        return "concurrency".into();
    }
    if text.contains("certificate")
        || text.contains("tls")
        || text.contains("transport")
        || text.contains("origin")
    {
        return "network".into();
    }
    if text.contains("component")
        || text.contains("dependency")
        || text.contains("third-party")
        || text.contains("supply chain")
    {
        return "supply-chain".into();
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

    #[test]
    fn test_catalog_from_invalid_json() {
        let result = CweCatalog::load_from_json("not valid json");
        assert!(result.is_err());
    }

    #[test]
    fn test_catalog_empty_json_array() {
        let catalog = CweCatalog::load_from_json("[]").unwrap();
        assert!(catalog.is_empty());
        assert_eq!(catalog.len(), 0);
    }

    #[test]
    fn test_insert_same_id_keeps_last_value() {
        let mut catalog = CweCatalog::new();
        catalog.insert(CweEntry::new("CWE-79", "XSS", "Original"));
        catalog.insert(CweEntry::new("CWE-79", "XSS", "Updated"));
        assert_eq!(catalog.len(), 1, "duplicate ID should not increase count");
        assert_eq!(
            catalog.get("CWE-79").unwrap().description,
            "Updated",
            "last insert should win for duplicate IDs"
        );
    }

    #[test]
    fn test_catalog_merge_json() {
        let json1 = r#"[{"id":"CWE-79","name":"XSS","description":"a","severity":null,"related_cwes":[],"capec_ids":[],"mitre_techniques":[],"detection_methods":[],"mitigations":[]}]"#;
        let json2 = r#"[{"id":"CWE-89","name":"SQLi","description":"b","severity":null,"related_cwes":[],"capec_ids":[],"mitre_techniques":[],"detection_methods":[],"mitigations":[]}]"#;
        let mut catalog = CweCatalog::load_from_json(json1).unwrap();
        catalog.merge_json(json2).unwrap();
        assert_eq!(catalog.len(), 2);
        assert!(catalog.get("CWE-79").is_some());
        assert!(catalog.get("CWE-89").is_some());
    }

    #[test]
    fn test_catalog_all_ids_and_entries() {
        let mut catalog = CweCatalog::new();
        catalog.insert(CweEntry::new("CWE-79", "XSS", "xss"));
        catalog.insert(CweEntry::new("CWE-89", "SQLi", "sqli"));
        let ids = catalog.all_ids();
        assert_eq!(ids.len(), 2);
        assert_eq!(catalog.all_entries().count(), 2);
    }

    #[test]
    fn test_catalog_categories() {
        let mut catalog = CweCatalog::new();
        catalog.insert(CweEntry::new("CWE-79", "Cross-site Scripting", "injection"));
        catalog.insert(CweEntry::new(
            "CWE-287",
            "Improper Authentication",
            "authentication bypass",
        ));
        let cats = catalog.categories();
        assert!(cats.contains_key("injection"));
        assert!(cats.contains_key("authentication"));
    }

    #[test]
    fn test_catalog_nonexistent_cwe() {
        let catalog = CweCatalog::new();
        assert!(catalog.get("CWE-0").is_none());
        assert!(catalog.get("").is_none());
        assert!(catalog.get("not-a-cwe").is_none());
    }

    #[test]
    fn test_catalog_debug_impl() {
        let catalog = CweCatalog::new();
        let debug = format!("{:?}", catalog);
        assert!(debug.contains("CweCatalog"));
    }
}
