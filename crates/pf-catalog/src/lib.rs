//! Content-addressed template catalog for weakness and killchain templates.

mod catalog;
pub mod flashcard_gen;
mod storage;

pub use catalog::{CatalogEntry, CatalogEntryKind, Difficulty, FlashcardMetadata, TemplateCatalog};
pub use storage::FileStorage;
