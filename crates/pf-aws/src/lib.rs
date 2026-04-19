//! pf-aws — AWS cloud resource scanner for Powderfinger.
//!
//! Provides static analysis of AWS resources for common misconfigurations,
//! producing `Finding` structs with CWE mappings. Mirrors the architecture
//! of `pf-investigate`'s Azure scanner.

pub mod resource;
pub mod rules;
pub mod scanner;

pub use resource::AwsResource;
pub use scanner::AwsScanner;
