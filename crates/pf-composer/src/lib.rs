//! Killchain composition from individual weakness templates.

mod composer;
pub mod killchain_library;
mod merger;

pub use composer::{CompositionError, KillchainComposer};
pub use killchain_library::{KillchainStepDef, KillchainTemplate, all_library_chains};
pub use merger::TemplateMerger;
