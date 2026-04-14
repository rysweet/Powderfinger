//! MITRE CWE hierarchy enrichment for the embedded catalog.
//!
//! Populates parent/child relationships, CWE types, security categories,
//! and Azure resource mappings. Data maps live in `hierarchy_data`.

use crate::catalog::CweCatalog;
use crate::hierarchy_data::{azure_resource_map, category_map, hierarchy_map};
use std::collections::HashMap;

/// Enrich a catalog with hierarchy, category, and Azure resource data.
pub fn enrich_catalog(catalog: &mut CweCatalog) {
    apply_hierarchy(catalog);
    apply_categories(catalog);
    apply_azure_resources(catalog);
    rebuild_children(catalog);
}

fn apply_hierarchy(catalog: &mut CweCatalog) {
    for (id, (parent, cwe_type)) in hierarchy_map() {
        if let Some(entry) = catalog.get_mut(id) {
            entry.parent_id = parent.map(String::from);
            entry.cwe_type = Some(cwe_type.to_string());
        }
    }
}

fn apply_categories(catalog: &mut CweCatalog) {
    for (id, cat) in category_map() {
        if let Some(entry) = catalog.get_mut(id) {
            entry.category = Some(cat.to_string());
        }
    }
}

fn apply_azure_resources(catalog: &mut CweCatalog) {
    for (id, resources) in azure_resource_map() {
        if let Some(entry) = catalog.get_mut(id) {
            entry.azure_resources = resources.iter().map(|s| s.to_string()).collect();
        }
    }
}

/// Rebuild children lists from parent_id fields for consistency.
fn rebuild_children(catalog: &mut CweCatalog) {
    let parent_map: HashMap<String, Vec<String>> = {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for entry in catalog.all_entries() {
            if let Some(ref parent) = entry.parent_id {
                map.entry(parent.clone())
                    .or_default()
                    .push(entry.id.clone());
            }
        }
        map
    };
    for (parent_id, children) in parent_map {
        if let Some(entry) = catalog.get_mut(&parent_id) {
            entry.children = children;
            entry.children.sort();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::embedded_catalog;

    #[test]
    fn test_enrich_preserves_existing_data() {
        let mut catalog = embedded_catalog().clone();
        let pre_len = catalog.len();
        enrich_catalog(&mut catalog);
        assert_eq!(
            catalog.len(),
            pre_len,
            "enrichment must not add/remove entries"
        );
    }

    #[test]
    fn test_hierarchy_applied() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let xss = catalog.get("CWE-79").unwrap();
        assert_eq!(xss.parent_id.as_deref(), Some("CWE-74"));
        assert_eq!(xss.cwe_type.as_deref(), Some("Base"));
    }

    #[test]
    fn test_children_populated() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let injection = catalog.get("CWE-74").unwrap();
        assert!(
            !injection.children.is_empty(),
            "CWE-74 should have children"
        );
        assert!(injection.children.contains(&"CWE-79".to_string()));
    }

    #[test]
    fn test_categories_applied() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let xss = catalog.get("CWE-79").unwrap();
        assert_eq!(xss.category.as_deref(), Some("injection"));
        let auth = catalog.get("CWE-287").unwrap();
        assert_eq!(auth.category.as_deref(), Some("authentication"));
    }

    #[test]
    fn test_azure_resources_applied() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let xss = catalog.get("CWE-79").unwrap();
        assert!(
            !xss.azure_resources.is_empty(),
            "CWE-79 should have Azure resources"
        );
    }

    #[test]
    fn test_ancestors_after_enrichment() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let ancestors = catalog.ancestors("CWE-79");
        let ids: Vec<&str> = ancestors.iter().map(|e| e.id.as_str()).collect();
        assert!(
            ids.contains(&"CWE-74"),
            "CWE-79 ancestor chain should include CWE-74"
        );
    }

    #[test]
    fn test_descendants_after_enrichment() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let desc = catalog.descendants("CWE-74");
        let ids: Vec<&str> = desc.iter().map(|e| e.id.as_str()).collect();
        assert!(
            ids.contains(&"CWE-79"),
            "CWE-74 descendants should include CWE-79"
        );
        assert!(
            ids.contains(&"CWE-89"),
            "CWE-74 descendants should include CWE-89"
        );
    }

    #[test]
    fn test_by_category_after_enrichment() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let injection = catalog.by_category("injection");
        assert!(injection.len() >= 10, "should have 10+ injection CWEs");
        let auth = catalog.by_category("authentication");
        assert!(auth.len() >= 5, "should have 5+ auth CWEs");
    }

    #[test]
    fn test_by_azure_resource() {
        let mut catalog = embedded_catalog().clone();
        enrich_catalog(&mut catalog);
        let web = catalog.by_azure_resource("Web/sites");
        assert!(web.len() >= 5, "should have 5+ CWEs for Web/sites");
    }
}
