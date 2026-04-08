//! CWE knowledge graph and MITRE integration for Powderfinger.

pub mod catalog;
pub mod embedded;
pub(crate) mod embedded_data;
pub(crate) mod embedded_data_2;
pub(crate) mod embedded_data_3;
pub mod search;
pub mod types;

pub use catalog::CweCatalog;
pub use embedded::embedded_catalog;
pub use search::CweSearch;
pub use types::CweEntry;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
