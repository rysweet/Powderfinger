//! MITRE ATT&CK technique types for weakness enrichment (#218).

use serde::{Deserialize, Serialize};

/// MITRE ATT&CK tactic categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum AttackTactic {
    Reconnaissance,
    ResourceDevelopment,
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    CommandAndControl,
    Exfiltration,
    Impact,
}

/// A MITRE ATT&CK technique reference.
///
/// Technique IDs follow the pattern `T\d{4}(\.\d{3})?` (e.g., T1552, T1078.004).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackTechnique {
    /// ATT&CK technique ID, e.g. "T1552.001"
    pub technique_id: String,
    /// Human-readable technique name
    pub name: String,
    /// ATT&CK tactic(s) this technique maps to
    pub tactics: Vec<AttackTactic>,
    /// URL to MITRE ATT&CK page
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl AttackTechnique {
    /// Create a new technique. Returns `None` if `technique_id` fails validation.
    ///
    /// SEC-ATT-1: Validate technique ID format (T followed by 4 digits, optional .3 digits)
    pub fn new(
        technique_id: impl Into<String>,
        name: impl Into<String>,
        tactics: Vec<AttackTactic>,
    ) -> Option<Self> {
        let id = technique_id.into();
        if !Self::is_valid_id(&id) {
            return None;
        }
        Some(Self {
            technique_id: id,
            name: name.into(),
            tactics,
            url: None,
        })
    }

    /// Validate ATT&CK technique ID format: T followed by exactly 4 digits,
    /// optionally followed by a dot and exactly 3 digits.
    pub fn is_valid_id(id: &str) -> bool {
        let bytes = id.as_bytes();
        if bytes.len() < 5 || bytes[0] != b'T' {
            return false;
        }
        let rest = &id[1..];
        let parts: Vec<&str> = rest.splitn(2, '.').collect();
        if parts[0].len() != 4 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if parts.len() == 2
            && (parts[1].len() != 3 || !parts[1].chars().all(|c| c.is_ascii_digit()))
        {
            return false;
        }
        true
    }

    /// Build ATT&CK URL from technique ID.
    pub fn mitre_url(&self) -> String {
        let path = self.technique_id.replace('.', "/");
        format!("https://attack.mitre.org/techniques/{path}/")
    }
}

#[cfg(test)]
#[path = "attack_tests.rs"]
mod attack_tests;
