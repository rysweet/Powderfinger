use crate::catalog::CweCatalog;
use crate::types::CweEntry;

/// Search interface over the CWE catalog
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
            .all_ids()
            .iter()
            .filter_map(|id| self.catalog.get(id))
            .filter(|e| {
                e.name.to_lowercase().contains(&kw_lower)
                    || e.description.to_lowercase().contains(&kw_lower)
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
