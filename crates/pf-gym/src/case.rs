//! Detection evaluation case types — derived from Killchain ground truth.

use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};

/// A single detection evaluation case derived from a killchain step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GymCase {
    pub id: String,
    pub source_eval: String,
    pub source_step_id: String,
    pub input_type: InputType,
    pub expected_cwe: String,
    pub expected_phase: KillchainPhase,
    pub expected_severity: Severity,
    pub expected_outputs: Vec<String>,
    pub expected_resources: Vec<String>,
    pub expected_connections: Vec<ConnectionTriple>,
    pub is_negative: bool,
}

/// Type of input provided to the detection pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum InputType {
    TerraformHcl,
    ResourcePlan,
    KillchainJson,
}

/// A from→to→dataflow triple for connection scoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConnectionTriple {
    pub from_step: String,
    pub to_step: String,
    pub data_flow: String,
}

impl ConnectionTriple {
    pub fn from_connection(conn: &StepConnection) -> Self {
        Self {
            from_step: conn.from_step.clone(),
            to_step: conn.to_step.clone(),
            data_flow: conn.data_flow.clone(),
        }
    }
}

/// A manifest of detection cases for a gym run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseManifest {
    pub suite_name: String,
    pub cases: Vec<GymCase>,
}

impl CaseManifest {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            suite_name: name.into(),
            cases: Vec::new(),
        }
    }

    pub fn positive_count(&self) -> usize {
        self.cases.iter().filter(|c| !c.is_negative).count()
    }

    pub fn negative_count(&self) -> usize {
        self.cases.iter().filter(|c| c.is_negative).count()
    }
}

/// Builds gym cases from killchain ground truth.
pub struct KillchainCaseBuilder;

impl KillchainCaseBuilder {
    /// Build positive detection cases from a killchain.
    pub fn from_killchain(killchain: &Killchain) -> Vec<GymCase> {
        let mut cases = Vec::new();

        for step in &killchain.steps {
            let connections = Self::connections_for_step(killchain, &step.id);
            cases.push(GymCase {
                id: format!("{}-{}", killchain.id, step.id),
                source_eval: killchain.id.clone(),
                source_step_id: step.id.clone(),
                input_type: InputType::TerraformHcl,
                expected_cwe: step
                    .weakness
                    .cwe_id
                    .clone()
                    .unwrap_or_else(|| "unknown".into()),
                expected_phase: step.phase.clone(),
                expected_severity: step.weakness.severity.clone(),
                expected_outputs: step.outputs.clone(),
                expected_resources: step.expected_resources.clone(),
                expected_connections: connections,
                is_negative: false,
            });
        }

        cases
    }

    /// Build a negative (hardened) case from a step.
    pub fn negative_case(killchain_id: &str, step: &KillchainStep) -> GymCase {
        GymCase {
            id: format!("{}-{}-negative", killchain_id, step.id),
            source_eval: killchain_id.to_string(),
            source_step_id: step.id.clone(),
            input_type: InputType::TerraformHcl,
            expected_cwe: step
                .weakness
                .cwe_id
                .clone()
                .unwrap_or_else(|| "unknown".into()),
            expected_phase: step.phase.clone(),
            expected_severity: step.weakness.severity.clone(),
            expected_outputs: vec![],
            expected_resources: step.expected_resources.clone(),
            expected_connections: vec![],
            is_negative: true,
        }
    }

    fn connections_for_step(kc: &Killchain, step_id: &str) -> Vec<ConnectionTriple> {
        kc.connections
            .iter()
            .filter(|c| c.from_step == step_id)
            .map(ConnectionTriple::from_connection)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::killchain::Killchain;
    use pf_types::weakness::Weakness;

    fn test_killchain() -> Killchain {
        let mut kc = Killchain::new("test-chain", "A test killchain");
        kc.add_step(KillchainStep {
            id: "s1".into(),
            weakness: Weakness::new("Log Exposure", "Logs leak secrets").with_cwe("CWE-532"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec![],
            outputs: vec!["exposed_secret".into()],
            order: 1,
            expected_resources: vec!["log_analytics".into(), "web_app".into()],
        });
        kc.add_step(KillchainStep {
            id: "s2".into(),
            weakness: Weakness::new("Weak Creds", "Insufficient credential protection")
                .with_cwe("CWE-522"),
            phase: KillchainPhase::CredentialAccess,
            prerequisites: vec!["s1".into()],
            outputs: vec!["stolen_cred".into()],
            order: 2,
            expected_resources: vec!["key_vault".into()],
        });
        kc.add_connection(StepConnection {
            from_step: "s1".into(),
            to_step: "s2".into(),
            data_flow: "exposed_secret".into(),
            description: "Secret from logs".into(),
            alternatives: vec![],
        });
        kc
    }

    #[test]
    fn test_build_cases_from_killchain() {
        let kc = test_killchain();
        let cases = KillchainCaseBuilder::from_killchain(&kc);
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].expected_cwe, "CWE-532");
        assert_eq!(cases[0].expected_phase, KillchainPhase::InitialAccess);
        assert_eq!(cases[0].expected_connections.len(), 1);
        assert!(!cases[0].is_negative);
    }

    #[test]
    fn test_negative_case() {
        let kc = test_killchain();
        let neg = KillchainCaseBuilder::negative_case(&kc.id, &kc.steps[0]);
        assert!(neg.is_negative);
        assert_eq!(neg.expected_cwe, "CWE-532");
    }

    #[test]
    fn test_case_manifest() {
        let kc = test_killchain();
        let mut manifest = CaseManifest::new("test-suite");
        manifest.cases = KillchainCaseBuilder::from_killchain(&kc);
        manifest
            .cases
            .push(KillchainCaseBuilder::negative_case(&kc.id, &kc.steps[0]));
        assert_eq!(manifest.positive_count(), 2);
        assert_eq!(manifest.negative_count(), 1);
    }

    #[test]
    fn test_connection_triple_from_connection() {
        let conn = StepConnection {
            from_step: "a".into(),
            to_step: "b".into(),
            data_flow: "token".into(),
            description: "test".into(),
            alternatives: vec![],
        };
        let triple = ConnectionTriple::from_connection(&conn);
        assert_eq!(triple.from_step, "a");
        assert_eq!(triple.data_flow, "token");
    }
}
