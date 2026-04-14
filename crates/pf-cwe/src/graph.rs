//! Graph traversal and hierarchy operations for the CWE knowledge graph.

use crate::catalog::CweCatalog;
use crate::types::CweEntry;
use std::collections::{BTreeSet, HashSet, VecDeque};

impl CweCatalog {
    /// Returns the parent chain from this CWE up to the root.
    pub fn ancestors(&self, cwe_id: &str) -> Vec<&CweEntry> {
        let mut result = Vec::new();
        let mut current = cwe_id.to_string();
        let mut visited = HashSet::new();
        while let Some(entry) = self.get(&current) {
            if let Some(ref parent) = entry.parent_id {
                if !visited.insert(parent.clone()) {
                    break;
                }
                if let Some(parent_entry) = self.get(parent) {
                    result.push(parent_entry);
                    current = parent.clone();
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        result
    }

    /// Returns all descendant CWEs (children, grandchildren, etc.).
    pub fn descendants(&self, cwe_id: &str) -> Vec<&CweEntry> {
        let mut result = Vec::new();
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back(cwe_id.to_string());
        visited.insert(cwe_id.to_string());
        while let Some(current) = queue.pop_front() {
            if let Some(entry) = self.get(&current) {
                for child_id in &entry.children {
                    if visited.insert(child_id.clone())
                        && let Some(child) = self.get(child_id)
                    {
                        result.push(child);
                        queue.push_back(child_id.clone());
                    }
                }
            }
        }
        result
    }

    /// Returns all CWEs reachable within `max_hops` via parent/child/related edges.
    pub fn reachable(&self, cwe_id: &str, max_hops: usize) -> Vec<&CweEntry> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(cwe_id.to_string());
        queue.push_back((cwe_id.to_string(), 0usize));
        let mut result = Vec::new();
        while let Some((current, depth)) = queue.pop_front() {
            if depth >= max_hops {
                continue;
            }
            if let Some(entry) = self.get(&current) {
                let mut neighbors = Vec::new();
                if let Some(ref p) = entry.parent_id {
                    neighbors.push(p.clone());
                }
                neighbors.extend(entry.children.iter().cloned());
                neighbors.extend(entry.related_cwes.iter().cloned());
                for neighbor in neighbors {
                    if visited.insert(neighbor.clone())
                        && let Some(n_entry) = self.get(&neighbor)
                    {
                        result.push(n_entry);
                        queue.push_back((neighbor, depth + 1));
                    }
                }
            }
        }
        result
    }

    /// Find CWEs by category (security domain).
    pub fn by_category(&self, category: &str) -> Vec<&CweEntry> {
        let cat_lower = category.to_lowercase();
        self.all_entries()
            .filter(|e| {
                e.category
                    .as_ref()
                    .is_some_and(|c| c.to_lowercase() == cat_lower)
            })
            .collect()
    }

    /// Find CWEs that map to a specific Azure resource type.
    pub fn by_azure_resource(&self, resource_type: &str) -> Vec<&CweEntry> {
        let rt_lower = resource_type.to_lowercase();
        self.all_entries()
            .filter(|e| {
                e.azure_resources
                    .iter()
                    .any(|r| r.to_lowercase().contains(&rt_lower))
            })
            .collect()
    }

    /// Returns the root CWEs (entries with no parent).
    pub fn roots(&self) -> Vec<&CweEntry> {
        self.all_entries()
            .filter(|e| e.parent_id.is_none())
            .collect()
    }

    /// Returns all unique categories present in the catalog.
    pub fn category_names(&self) -> BTreeSet<String> {
        self.all_entries()
            .filter_map(|e| e.category.clone())
            .collect()
    }

    /// Returns all unique Azure resource types across all CWEs.
    pub fn azure_resource_types(&self) -> BTreeSet<String> {
        self.all_entries()
            .flat_map(|e| e.azure_resources.iter().cloned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_catalog() -> CweCatalog {
        let mut catalog = CweCatalog::new();
        let mut root = CweEntry::new("CWE-20", "Input Validation", "Root class");
        root.cwe_type = Some("Class".into());
        root.category = Some("injection".into());
        root.children = vec!["CWE-74".into()];

        let mut mid = CweEntry::new("CWE-74", "Injection", "Injection base");
        mid.parent_id = Some("CWE-20".into());
        mid.cwe_type = Some("Base".into());
        mid.category = Some("injection".into());
        mid.children = vec!["CWE-79".into(), "CWE-89".into()];
        mid.related_cwes = vec!["CWE-116".into()];

        let mut xss = CweEntry::new("CWE-79", "XSS", "Cross-site scripting");
        xss.parent_id = Some("CWE-74".into());
        xss.cwe_type = Some("Base".into());
        xss.category = Some("injection".into());
        xss.azure_resources = vec!["Microsoft.Web/sites".into()];

        let mut sqli = CweEntry::new("CWE-89", "SQL Injection", "SQL injection");
        sqli.parent_id = Some("CWE-74".into());
        sqli.cwe_type = Some("Base".into());
        sqli.category = Some("injection".into());
        sqli.azure_resources = vec!["Microsoft.Sql/servers".into()];

        let mut unrelated = CweEntry::new("CWE-287", "Auth Bypass", "Authentication");
        unrelated.category = Some("authentication".into());
        unrelated.azure_resources = vec!["Microsoft.Web/sites".into()];

        catalog.insert(root);
        catalog.insert(mid);
        catalog.insert(xss);
        catalog.insert(sqli);
        catalog.insert(unrelated);
        catalog
    }

    #[test]
    fn test_ancestors() {
        let catalog = test_catalog();
        let ancestors = catalog.ancestors("CWE-79");
        let ids: Vec<&str> = ancestors.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["CWE-74", "CWE-20"]);
    }

    #[test]
    fn test_ancestors_of_root() {
        let catalog = test_catalog();
        assert!(catalog.ancestors("CWE-20").is_empty());
    }

    #[test]
    fn test_descendants() {
        let catalog = test_catalog();
        let desc = catalog.descendants("CWE-20");
        let mut ids: Vec<&str> = desc.iter().map(|e| e.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, vec!["CWE-74", "CWE-79", "CWE-89"]);
    }

    #[test]
    fn test_descendants_leaf() {
        let catalog = test_catalog();
        assert!(catalog.descendants("CWE-79").is_empty());
    }

    #[test]
    fn test_reachable() {
        let catalog = test_catalog();
        let reach = catalog.reachable("CWE-79", 2);
        let ids: BTreeSet<&str> = reach.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains("CWE-74"));
        assert!(ids.contains("CWE-89"));
    }

    #[test]
    fn test_reachable_zero_hops() {
        let catalog = test_catalog();
        assert!(catalog.reachable("CWE-79", 0).is_empty());
    }

    #[test]
    fn test_by_category() {
        let catalog = test_catalog();
        let injection = catalog.by_category("injection");
        assert_eq!(injection.len(), 4);
        let auth = catalog.by_category("authentication");
        assert_eq!(auth.len(), 1);
    }

    #[test]
    fn test_by_azure_resource() {
        let catalog = test_catalog();
        let web = catalog.by_azure_resource("Web/sites");
        assert_eq!(web.len(), 2);
        let sql = catalog.by_azure_resource("Sql/servers");
        assert_eq!(sql.len(), 1);
    }

    #[test]
    fn test_roots() {
        let catalog = test_catalog();
        let roots = catalog.roots();
        let root_ids: Vec<&str> = roots.iter().map(|e| e.id.as_str()).collect();
        assert!(root_ids.contains(&"CWE-20"));
        assert!(root_ids.contains(&"CWE-287"));
    }

    #[test]
    fn test_category_names() {
        let catalog = test_catalog();
        let cats = catalog.category_names();
        assert!(cats.contains("injection"));
        assert!(cats.contains("authentication"));
    }

    #[test]
    fn test_azure_resource_types() {
        let catalog = test_catalog();
        let types = catalog.azure_resource_types();
        assert!(types.contains("Microsoft.Web/sites"));
        assert!(types.contains("Microsoft.Sql/servers"));
    }
}
