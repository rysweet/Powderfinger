//! pf-gym — Detection evaluation harness for Powderfinger killchains.
//!
//! Scores detection fitness against killchain ground truth using:
//! - Per-CWE precision/recall/F1
//! - Phase coverage (fraction of KillchainPhases detected)
//! - Connection recall (fraction of StepConnections identified)
//! - Resource localization accuracy
//! - Severity calibration
//! - False-positive rate on hardened negative cases
//!
//! D-series levels (D1–D15) parallel L-series generation levels in pf-eval.

pub mod benchmark;
pub mod case;
pub mod external_corpus;
pub mod history;
pub mod improve;
#[cfg(test)]
mod improve_tests;
pub mod levels;
pub mod levels_advanced;
pub mod levels_investigation;
pub mod negative;
pub mod reviewer;
pub mod runner;
pub mod scorer;
pub mod sqlite_history;

// Re-export key types for convenience
pub use case::{CaseManifest, GymCase, KillchainCaseBuilder};
pub use external_corpus::{CorpusSource, CorpusSummary, ExternalCase};
pub use history::{GymRunRecord, RunHistory, ScoreDelta};
pub use improve::{
    AgentPromptProposal, FailurePattern, analyze_failures, apply_accepted_proposals,
    generate_proposals,
};
pub use levels::{DetectionLevel, DetectionLevelResult, eval_detection_level};
pub use negative::{HardenedCase, generate_hardened_cases};
pub use reviewer::{OverfittingReviewer, ProposalReview, ReviewSummary, ReviewVerdict};
pub use runner::{DetectorType, GymConfig, GymRunResult, GymRunner};
pub use scorer::{DetectionFinding, GymScore, GymScorer};
pub use sqlite_history::SqliteHistory;
