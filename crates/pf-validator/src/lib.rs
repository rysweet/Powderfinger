//! Deployment validation against CWE criteria.

mod probes;
mod validator;

pub use probes::{Probe, ProbeKind, ProbeResult, probes_for_cwe};
pub use validator::{ValidationError, Validator};
