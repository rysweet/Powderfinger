//! Compliance framework types — maps CWE findings to regulatory controls.
//!
//! Supports CIS Azure Benchmark, NIST 800-53, and SOC 2 frameworks.

use serde::{Deserialize, Serialize};

/// Supported compliance frameworks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceFramework {
    CisAzure,
    Nist80053,
    Soc2,
}

impl ComplianceFramework {
    /// Human-readable display name.
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::CisAzure => "CIS Azure Benchmark",
            Self::Nist80053 => "NIST 800-53",
            Self::Soc2 => "SOC 2",
        }
    }

    /// All supported frameworks.
    pub fn all() -> &'static [ComplianceFramework] {
        &[Self::CisAzure, Self::Nist80053, Self::Soc2]
    }
}

impl std::fmt::Display for ComplianceFramework {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

/// A single control mapping from a CWE to a compliance framework control.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceMapping {
    pub cwe_id: String,
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub control_title: String,
}

/// Detail about a specific compliance control and its associated findings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlDetail {
    pub control_id: String,
    pub control_title: String,
    pub framework: ComplianceFramework,
    pub finding_count: usize,
    pub cwe_ids: Vec<String>,
}

/// Summary of compliance coverage for a set of findings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceSummary {
    pub framework: ComplianceFramework,
    pub total_controls_mapped: usize,
    pub controls_with_findings: usize,
    pub controls: Vec<ControlDetail>,
}

#[cfg(test)]
#[path = "compliance_tests.rs"]
mod tests;
