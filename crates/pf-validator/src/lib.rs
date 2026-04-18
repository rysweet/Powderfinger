//! Deployment validation against CWE criteria.

mod checkers;
pub mod cmd_timeout;
mod executor;
pub mod exploit_executor;
pub mod exploit_probes;
pub(crate) mod exploit_steps;
pub mod feedback;
pub mod plan_analysis;
mod plan_parsing;
mod probes;
pub mod reference_matching;
pub mod scoring;
pub mod template_validation;
pub(crate) mod terraform_check;
mod test_mocks;
mod validator;

pub use executor::{ExecutionContext, execute_probes};
pub use exploit_executor::{ExploitContext, execute_exploit_probes};
pub use exploit_probes::{ExploitProbe, ExploitResult, exploit_probes_for_cwe};
pub use feedback::{ValidationFeedback, generate_feedback, generate_feedback_all};
pub use plan_analysis::{PlanAnalysisResult, PlanMethod, analyze_plan, analyze_plans};
pub use probes::{Probe, ProbeKind, ProbeResult, probes_for_cwe};
pub use reference_matching::{ReferenceMatchResult, check_reference_match};
pub use scoring::{
    AdversarialResult, AdversarialRuling, DeployCheckResult, LeveledFeedback, LoopScores,
    ValidationLevel, generate_complete_feedback, generate_full_leveled_feedback,
    generate_leveled_feedback,
};
pub use template_validation::{TemplateValidation, validate_all, validate_template};
pub use validator::{ValidationError, Validator};
