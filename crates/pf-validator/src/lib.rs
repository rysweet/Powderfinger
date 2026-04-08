//! Deployment validation against CWE criteria.

mod checkers;
mod executor;
pub mod feedback;
mod probes;
pub mod reference_matching;
pub mod template_validation;
pub(crate) mod terraform_check;
mod validator;

pub use executor::{ExecutionContext, execute_probes};
pub use feedback::{ValidationFeedback, generate_feedback, generate_feedback_all};
pub use probes::{Probe, ProbeKind, ProbeResult, probes_for_cwe};
pub use reference_matching::{ReferenceMatchResult, check_reference_match};
pub use template_validation::{TemplateValidation, validate_all, validate_template};
pub use validator::{ValidationError, Validator};
