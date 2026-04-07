//! Content-addressed template catalog for weakness and killchain templates.

mod catalog;
mod storage;

pub use catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
pub use storage::FileStorage;
