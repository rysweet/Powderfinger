//! CWE knowledge graph and MITRE integration for Powderfinger.

pub mod catalog;
pub mod search;
pub mod types;

pub use catalog::CweCatalog;
pub use search::CweSearch;
pub use types::CweEntry;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
