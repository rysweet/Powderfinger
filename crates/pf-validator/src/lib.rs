//! Deployment validation against CWE criteria.

mod checkers;
mod executor;
mod probes;
pub mod template_validation;
mod validator;

pub use executor::{ExecutionContext, execute_probes};
pub use probes::{Probe, ProbeKind, ProbeResult, probes_for_cwe};
pub use template_validation::{TemplateValidation, validate_all, validate_template};
pub use validator::{ValidationError, Validator};
