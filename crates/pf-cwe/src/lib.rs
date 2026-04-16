//! CWE knowledge graph and MITRE integration for Powderfinger.
//!
//! Provides a structured CWE catalog with hierarchy traversal,
//! Azure resource mappings, and category-based queries.

pub mod catalog;
pub mod embedded;
pub(crate) mod embedded_data;
pub(crate) mod embedded_data_2;
pub(crate) mod embedded_data_3;
pub(crate) mod embedded_data_4;
pub(crate) mod embedded_data_5;
pub(crate) mod embedded_data_6;
pub(crate) mod embedded_data_7;
pub(crate) mod embedded_data_8;
pub(crate) mod embedded_data_9;
pub(crate) mod embedded_data_10;
pub(crate) mod embedded_data_11;
pub(crate) mod embedded_data_12;
pub mod graph;
pub mod hierarchy;
pub(crate) mod hierarchy_data;
pub(crate) mod hierarchy_data_azure;
pub(crate) mod hierarchy_data_ext;
pub(crate) mod hierarchy_data_part3;
pub(crate) mod hierarchy_data_part4;
pub(crate) mod hierarchy_data_part5;
pub(crate) mod hierarchy_data_part6;
pub(crate) mod hierarchy_data_part7;
pub(crate) mod category_data_part3;
pub(crate) mod category_data_part4;
pub(crate) mod category_data_part5;
pub(crate) mod category_data_part6;
pub mod search;
pub mod types;

pub use catalog::CweCatalog;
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
