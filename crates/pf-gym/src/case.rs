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

impl GymCase {
    /// Build a GymCase from a pf-catalog CatalogEntry (Issue #43 Part 6 item 3).
    pub fn from_catalog_entry(entry: &pf_catalog::CatalogEntry) -> Self {
        let cwe = entry
            .cwe_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let phase = cwe_to_default_phase(&cwe);
        let severity = cwe_to_default_severity(&cwe);
        Self {
            id: format!(
                "catalog-{}",
                entry.content_hash.chars().take(12).collect::<String>()
            ),
            source_eval: "pf-catalog".into(),
            source_step_id: entry.name.clone(),
            input_type: InputType::TerraformHcl,
            expected_cwe: cwe,
            expected_phase: phase,
            expected_severity: severity,
            expected_outputs: vec![],
            expected_resources: vec![],
            expected_connections: vec![],
            is_negative: false,
        }
    }
}

/// Map CWE to a default KillchainPhase for catalog entries without chain context.
fn cwe_to_default_phase(cwe: &str) -> KillchainPhase {
    match cwe {
        "CWE-284" | "CWE-287" | "CWE-306" | "CWE-862" | "CWE-863" => KillchainPhase::InitialAccess,
        "CWE-269" | "CWE-732" | "CWE-285" => KillchainPhase::PrivilegeEscalation,
        "CWE-522" | "CWE-320" | "CWE-798" => KillchainPhase::CredentialAccess,
        "CWE-89" | "CWE-94" | "CWE-78" | "CWE-77" => KillchainPhase::Execution,
        "CWE-311" | "CWE-319" | "CWE-327" => KillchainPhase::Collection,
        "CWE-532" | "CWE-778" | "CWE-200" => KillchainPhase::Discovery,
        "CWE-918" => KillchainPhase::LateralMovement,
        _ => KillchainPhase::InitialAccess,
    }
}

/// Map CWE to a default severity based on typical impact.
fn cwe_to_default_severity(cwe: &str) -> Severity {
    match cwe {
        // Critical: injection, code execution, privilege escalation
        "CWE-89" | "CWE-94" | "CWE-78" | "CWE-77" | "CWE-269" => Severity::Critical,
        // High: auth bypass, credential exposure, SSRF
        "CWE-287" | "CWE-306" | "CWE-522" | "CWE-798" | "CWE-918" | "CWE-862" | "CWE-863" => {
            Severity::High
        }
        // Medium: weak crypto, info disclosure, logging issues
        "CWE-311" | "CWE-319" | "CWE-327" | "CWE-532" | "CWE-284" | "CWE-732" | "CWE-285" => {
            Severity::Medium
        }
        // Low: informational exposure, insufficient logging
        "CWE-200" | "CWE-778" => Severity::Low,
        _ => Severity::Medium,
    }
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

    /// Build a manifest from all entries in a pf-catalog TemplateCatalog.
    pub fn from_catalog(catalog: &pf_catalog::TemplateCatalog) -> Self {
        let mut manifest = Self::new("pf-catalog-snapshot");
        for entry in catalog.entries() {
            manifest.cases.push(GymCase::from_catalog_entry(entry));
        }
        manifest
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

    #[test]
    fn test_from_catalog_entry() {
        use pf_catalog::{CatalogEntry, CatalogEntryKind};
        use pf_types::terraform::TerraformTemplate;
        let template = TerraformTemplate::new("resource \"azurerm_storage_account\" \"s\" {}");
        let entry = CatalogEntry::new(CatalogEntryKind::Weakness, "test-vuln", "A test", template)
            .with_cwes(vec!["CWE-311".into()]);
        let case = GymCase::from_catalog_entry(&entry);
        assert_eq!(case.expected_cwe, "CWE-311");
        assert_eq!(case.expected_phase, KillchainPhase::Collection);
        assert!(!case.is_negative);
        assert!(case.id.starts_with("catalog-"));
    }

    #[test]
    fn test_manifest_from_catalog() {
        use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
        use pf_types::terraform::TerraformTemplate;
        let mut catalog = TemplateCatalog::new();
        let t1 = TerraformTemplate::new("resource \"azurerm_storage_account\" \"s\" {}");
        let t2 = TerraformTemplate::new("resource \"azurerm_key_vault\" \"kv\" {}");
        catalog.insert(
            CatalogEntry::new(CatalogEntryKind::Weakness, "vuln1", "d1", t1)
                .with_cwes(vec!["CWE-311".into()]),
        );
        catalog.insert(
            CatalogEntry::new(CatalogEntryKind::Weakness, "vuln2", "d2", t2)
                .with_cwes(vec!["CWE-522".into()]),
        );
        let manifest = CaseManifest::from_catalog(&catalog);
        assert_eq!(manifest.cases.len(), 2);
        assert!(manifest.cases.iter().any(|c| c.expected_cwe == "CWE-311"));
        assert!(manifest.cases.iter().any(|c| c.expected_cwe == "CWE-522"));
    }
}
