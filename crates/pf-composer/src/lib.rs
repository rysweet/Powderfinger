//! Killchain composition from individual weakness templates.

mod composer;
pub mod graph_builder;
pub mod killchain_library;
mod merger;
pub mod scoring;

pub use composer::{CompositionError, KillchainComposer};
pub use killchain_library::{KillchainStepDef, KillchainTemplate, all_library_chains};
pub use merger::TemplateMerger;
