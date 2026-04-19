//! CWE knowledge graph and MITRE integration for Powderfinger.
//!
//! Provides a structured CWE catalog with hierarchy traversal,
//! Azure resource mappings, and category-based queries.

pub mod attack;
pub mod catalog;
pub mod compliance;
pub mod compliance_data;
pub mod embed;
pub mod embedded;
pub(crate) mod embedded_data;
pub(crate) mod embedded_data_10;
pub(crate) mod embedded_data_2;
pub(crate) mod embedded_data_3;
pub(crate) mod embedded_data_4;
pub(crate) mod embedded_data_5;
pub(crate) mod embedded_data_6;
pub(crate) mod embedded_data_7;
pub(crate) mod embedded_data_8;
pub(crate) mod embedded_data_9;
pub mod graph;
pub mod hierarchy;
pub(crate) mod hierarchy_data;
pub(crate) mod hierarchy_data_azure;
pub(crate) mod hierarchy_data_ext;
pub mod search;
pub mod semantic;
pub mod types;

pub use attack::{attack_techniques_for_cwe, collect_tactics};
pub use catalog::CweCatalog;
pub use compliance::{compliance_for_cwe, cwes_for_framework, summarize_compliance};
pub use embedded::embedded_catalog;
pub use search::CweSearch;
pub use types::CweEntry;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_modules_accessible() {
        // Verify key re-exports are accessible
        let catalog = crate::CweCatalog::new();
        assert!(catalog.is_empty());
        let embedded = crate::embedded_catalog();
        assert!(!embedded.is_empty());
    }
}
