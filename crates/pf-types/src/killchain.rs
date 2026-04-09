use serde::{Deserialize, Serialize};

use crate::weakness::Weakness;

/// Role of a step within a killchain (maps to kill chain phases)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KillchainPhase {
    Reconnaissance,
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    Exfiltration,
    Impact,
    Custom(String),
}

/// Connection between killchain steps (how output of one feeds the next)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StepConnection {
    pub from_step: String,
    pub to_step: String,
    pub data_flow: String,
    pub description: String,
    /// Alternative valid paths for the same transition (for scoring flexibility)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<StepConnection>,
}

/// A single step in a killchain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KillchainStep {
    pub id: String,
    pub weakness: Weakness,
    pub phase: KillchainPhase,
    pub prerequisites: Vec<String>,
    pub outputs: Vec<String>,
    pub order: u32,
    /// Azure resource names expected from the terrain planner
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_resources: Vec<String>,
}

/// A composed killchain — one or more weaknesses arranged as an attack sequence
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Killchain {
    pub id: String,
    pub name: String,
    pub description: String,
    pub steps: Vec<KillchainStep>,
    pub connections: Vec<StepConnection>,
    pub tags: Vec<String>,
}

impl Killchain {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            description: description.into(),
            steps: Vec::new(),
            connections: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub fn add_step(&mut self, step: KillchainStep) {
        self.steps.push(step);
    }

    pub fn add_connection(&mut self, connection: StepConnection) {
        self.connections.push(connection);
    }

    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    /// Returns steps in execution order
    pub fn ordered_steps(&self) -> Vec<&KillchainStep> {
        let mut steps: Vec<&KillchainStep> = self.steps.iter().collect();
        steps.sort_by_key(|s| s.order);
        steps
    }

    /// Check if all steps have terraform templates (is deployable)
    pub fn is_deployable(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| s.weakness.is_deployable())
    }

    /// Get all CWE IDs referenced in this killchain
    pub fn cwe_ids(&self) -> Vec<String> {
        self.steps
            .iter()
            .filter_map(|s| s.weakness.cwe_id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weakness::Weakness;

    fn make_step(id: &str, cwe: &str, order: u32, phase: KillchainPhase) -> KillchainStep {
        KillchainStep {
            id: id.into(),
            weakness: Weakness::new(format!("Weakness {id}"), "test").with_cwe(cwe),
            phase,
            prerequisites: vec![],
            outputs: vec![],
            order,
            expected_resources: vec![],
        }
    }

    #[test]
    fn test_killchain_builder() {
        let mut kc = Killchain::new("Test Chain", "A test killchain");
        kc.add_step(make_step("s1", "CWE-532", 1, KillchainPhase::InitialAccess));
        kc.add_step(make_step(
            "s2",
            "CWE-522",
            2,
            KillchainPhase::CredentialAccess,
        ));

        assert_eq!(kc.step_count(), 2);
        assert_eq!(kc.cwe_ids(), vec!["CWE-532", "CWE-522"]);
    }

    #[test]
    fn test_killchain_ordering() {
        let mut kc = Killchain::new("Order Test", "test");
        kc.add_step(make_step(
            "s2",
            "CWE-522",
            2,
            KillchainPhase::CredentialAccess,
        ));
        kc.add_step(make_step("s1", "CWE-532", 1, KillchainPhase::InitialAccess));

        let ordered = kc.ordered_steps();
        assert_eq!(ordered[0].order, 1);
        assert_eq!(ordered[1].order, 2);
    }

    #[test]
    fn test_killchain_serialization() {
        let kc = Killchain::new("Serialize Test", "test");
        let json = serde_json::to_string(&kc).unwrap();
        let parsed: Killchain = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.name, kc.name);
    }

    #[test]
    fn test_step_connection() {
        let conn = StepConnection {
            from_step: "s1".into(),
            to_step: "s2".into(),
            data_flow: "extracted_secret".into(),
            description: "Secret from logs feeds credential access".into(),
            alternatives: vec![],
        };
        let json = serde_json::to_string(&conn).unwrap();
        let parsed: StepConnection = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, conn);
    }
}
