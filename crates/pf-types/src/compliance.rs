//! Compliance framework mapping types (#221).
//!
//! Maps CWE weaknesses to regulatory/compliance controls
//! (NIST 800-53, CIS, PCI-DSS, SOC 2, ISO 27001).

use serde::{Deserialize, Serialize};

/// Supported compliance frameworks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceFramework {
    Nist80053,
    CisAzure,
    CisAws,
    CisGcp,
    PciDss,
    Soc2,
    Iso27001,
}

impl std::fmt::Display for ComplianceFramework {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nist80053 => write!(f, "NIST 800-53"),
            Self::CisAzure => write!(f, "CIS Azure"),
            Self::CisAws => write!(f, "CIS AWS"),
            Self::CisGcp => write!(f, "CIS GCP"),
            Self::PciDss => write!(f, "PCI DSS"),
            Self::Soc2 => write!(f, "SOC 2"),
            Self::Iso27001 => write!(f, "ISO 27001"),
        }
    }
}

/// A specific compliance control reference.
///
/// SEC-COMP-1: `framework_version` is present on all controls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Framework version, e.g. "rev5" for NIST 800-53, "2.0" for CIS Azure.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework_version: String,
}

/// A collection of compliance control mappings for a weakness/finding.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ComplianceMapping {
    pub controls: Vec<ComplianceControl>,
}

impl ComplianceMapping {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_control(&mut self, control: ComplianceControl) {
        self.controls.push(control);
    }

    /// Return unique frameworks referenced in this mapping.
    pub fn frameworks(&self) -> Vec<&ComplianceFramework> {
        let mut seen = std::collections::HashSet::new();
        self.controls
            .iter()
            .filter_map(|c| {
                if seen.insert(&c.framework) {
                    Some(&c.framework)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Check if mapping has no controls.
    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }

    /// Count of controls.
    pub fn len(&self) -> usize {
        self.controls.len()
    }

    /// Filter controls by framework.
    pub fn by_framework(&self, framework: &ComplianceFramework) -> Vec<&ComplianceControl> {
        self.controls
            .iter()
            .filter(|c| &c.framework == framework)
            .collect()
    }
}

#[cfg(test)]
#[path = "compliance_tests.rs"]
mod compliance_tests;
