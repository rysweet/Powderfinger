use crate::catalog::CweCatalog;
use crate::types::CweEntry;

/// Search interface over the CWE catalog
#[derive(Debug, Clone)]
pub struct CweSearch<'a> {
    catalog: &'a CweCatalog,
}

impl<'a> CweSearch<'a> {
    pub fn new(catalog: &'a CweCatalog) -> Self {
        Self { catalog }
    }

    pub fn by_id(&self, cwe_id: &str) -> Option<&CweEntry> {
        self.catalog.get(cwe_id)
    }

    pub fn by_keyword(&self, keyword: &str) -> Vec<&CweEntry> {
        let kw_lower = keyword.to_lowercase();
        self.catalog
            .all_entries()
            .filter(|e| {
                e.name.to_lowercase().contains(&kw_lower)
                    || e.description.to_lowercase().contains(&kw_lower)
            })
            .collect()
    }

    /// Returns all entries matching the given severity level (e.g. "Critical", "High", "Medium").
    pub fn by_severity(&self, severity: &str) -> Vec<&CweEntry> {
        let sev_lower = severity.to_lowercase();
        self.catalog
            .all_entries()
            .filter(|e| {
                e.severity
                    .as_ref()
                    .is_some_and(|s| s.to_lowercase() == sev_lower)
            })
            .collect()
    }

    /// Returns entries that are related to the given CWE id.
    ///
    /// An entry is considered related if:
    /// - The target CWE lists it in `related_cwes`, or
    /// - It lists the target CWE in its own `related_cwes`.
    pub fn by_related(&self, cwe_id: &str) -> Vec<&CweEntry> {
        // Collect IDs listed as related by the target entry itself.
        let forward: Vec<String> = self
            .catalog
            .get(cwe_id)
            .map(|e| e.related_cwes.clone())
            .unwrap_or_default();

        self.catalog
            .all_entries()
            .filter(|e| {
                if e.id == cwe_id {
                    return false;
                }
                // Forward: target lists this entry
                if forward.contains(&e.id) {
                    return true;
                }
                // Reverse: this entry lists the target
                e.related_cwes.iter().any(|r| r == cwe_id)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_by_keyword() {
        let mut catalog = CweCatalog::new();
        catalog.insert(CweEntry::new(
            "CWE-79",
            "Cross-site Scripting",
            "XSS vulnerability",
        ));
        catalog.insert(CweEntry::new(
            "CWE-89",
            "SQL Injection",
            "SQL injection vulnerability",
        ));

        let search = CweSearch::new(&catalog);
        let results = search.by_keyword("injection");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "CWE-89");
    }
}
