//! Benchmark suite loading — Tier 1 (pf-catalog), Tier 3 (reference scenarios).

use crate::case::{CaseManifest, GymCase, InputType};
use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::weakness::{Severity, Weakness};
use serde::Deserialize;

/// Load the eval-c secret chain from embedded data.
pub fn secret_chain_manifest() -> CaseManifest {
    let kc = secret_chain_killchain();
    let cases = crate::case::KillchainCaseBuilder::from_killchain(&kc);
    let mut manifest = CaseManifest::new("eval-c-secret-chain");
    manifest.cases = cases;
    manifest
}

/// Load Nationfirst reference scenarios from JSON.
pub fn nationfirst_manifest(json: &str) -> Result<CaseManifest, String> {
    load_msecadapt_manifest("nationfirst", json)
}

/// Load Ridgeline reference scenarios from JSON.
pub fn ridgeline_manifest(json: &str) -> Result<CaseManifest, String> {
    load_msecadapt_manifest("ridgeline", json)
}

/// Generic MSecADAPT JSON loader (public, for CLI benchmark command).
pub fn load_msec_manifest(json: &str) -> Result<CaseManifest, String> {
    load_msecadapt_manifest("msec", json)
}

/// Build a pf-catalog snapshot manifest from all supported CWEs.
pub fn catalog_snapshot_manifest() -> CaseManifest {
    let cwes = pf_terrain::rules::supported_cwes();
    let catalog = pf_cwe::embedded_catalog();
    let mut manifest = CaseManifest::new("pf-catalog-snapshot");

    for (i, cwe_id) in cwes.iter().enumerate() {
        let entry = catalog.get(cwe_id);
        let name = entry
            .map(|e| e.name.clone())
            .unwrap_or_else(|| cwe_id.to_string());

        manifest.cases.push(GymCase {
            id: format!("catalog-{cwe_id}"),
            source_eval: "pf-catalog".into(),
            source_step_id: format!("step-{cwe_id}"),
            input_type: InputType::TerraformHcl,
            expected_cwe: cwe_id.to_string(),
            expected_phase: KillchainPhase::InitialAccess,
            expected_severity: Severity::Medium,
            expected_outputs: vec![],
            expected_resources: vec![],
            expected_connections: vec![],
            is_negative: false,
        });

        let _ = (i, name); // used for side-effect-free iteration
    }

    manifest
}

// --- Internal: MSecADAPT JSON parsing ---

#[derive(Deserialize)]
struct MSecAdaptScenario {
    name: String,
    objectives: Vec<MSecObjective>,
}

#[derive(Deserialize)]
struct MSecObjective {
    id: String,
    killchains: Vec<MSecKillchain>,
}

#[derive(Deserialize)]
struct MSecKillchain {
    id: String,
    name: String,
    steps: Vec<MSecStep>,
    connections: Vec<MSecConnection>,
}

#[derive(Deserialize)]
struct MSecStep {
    id: String,
    name: String,
    phase: String,
    expected_resources: Vec<String>,
    prerequisites: Vec<String>,
    outputs: Vec<String>,
}

#[derive(Deserialize)]
struct MSecConnection {
    from_step: String,
    to_step: String,
    data_flow: String,
    description: String,
}

fn load_msecadapt_manifest(name: &str, json: &str) -> Result<CaseManifest, String> {
    let scenario: MSecAdaptScenario =
        serde_json::from_str(json).map_err(|e| format!("JSON parse error: {e}"))?;

    let mut manifest = CaseManifest::new(format!("{name}-{}", scenario.name));

    for obj in &scenario.objectives {
        for kc in &obj.killchains {
            let killchain = msec_to_killchain(&obj.id, kc);
            let cases = crate::case::KillchainCaseBuilder::from_killchain(&killchain);
            manifest.cases.extend(cases);
        }
    }

    Ok(manifest)
}

fn msec_to_killchain(obj_id: &str, kc: &MSecKillchain) -> Killchain {
    let mut killchain = Killchain::new(format!("{obj_id}-{}", kc.id), &kc.name);

    for (i, step) in kc.steps.iter().enumerate() {
        killchain.add_step(KillchainStep {
            id: step.id.clone(),
            weakness: Weakness::new(&step.name, &step.name),
            phase: parse_phase(&step.phase),
            prerequisites: step.prerequisites.clone(),
            outputs: step.outputs.clone(),
            order: (i + 1) as u32,
            expected_resources: step.expected_resources.clone(),
        });
    }

    for conn in &kc.connections {
        killchain.add_connection(StepConnection {
            from_step: conn.from_step.clone(),
            to_step: conn.to_step.clone(),
            data_flow: conn.data_flow.clone(),
            description: conn.description.clone(),
            alternatives: vec![],
        });
    }

    killchain
}

fn parse_phase(s: &str) -> KillchainPhase {
    match s {
        "initial_access" => KillchainPhase::InitialAccess,
        "discovery" => KillchainPhase::Discovery,
        "credential_access" => KillchainPhase::CredentialAccess,
        "privilege_escalation" => KillchainPhase::PrivilegeEscalation,
        "lateral_movement" => KillchainPhase::LateralMovement,
        "execution" => KillchainPhase::Execution,
        "persistence" => KillchainPhase::Persistence,
        "defense_evasion" => KillchainPhase::DefenseEvasion,
        "collection" => KillchainPhase::Collection,
        "exfiltration" => KillchainPhase::Exfiltration,
        "impact" => KillchainPhase::Impact,
        "reconnaissance" => KillchainPhase::Reconnaissance,
        other => KillchainPhase::Custom(other.to_string()),
    }
}

fn secret_chain_killchain() -> Killchain {
    let mut kc = Killchain::new(
        "eval-c-secret-chain",
        "CWE-532 → CWE-522 → CWE-269 → CWE-94",
    );
    let steps = [
        (
            "step-1-log-exposure",
            "CWE-532",
            "initial_access",
            "exposed_secret",
        ),
        (
            "step-2-credential-harvest",
            "CWE-522",
            "credential_access",
            "stolen_cred",
        ),
        (
            "step-3-privesc",
            "CWE-269",
            "privilege_escalation",
            "elevated_access",
        ),
        ("step-4-code-exec", "CWE-94", "execution", "code_execution"),
    ];

    for (i, (id, cwe, phase, output)) in steps.iter().enumerate() {
        kc.add_step(KillchainStep {
            id: id.to_string(),
            weakness: Weakness::new(*cwe, format!("Step {}", i + 1)).with_cwe(*cwe),
            phase: parse_phase(phase),
            prerequisites: if i > 0 {
                vec![steps[i - 1].0.into()]
            } else {
                vec![]
            },
            outputs: vec![output.to_string()],
            order: (i + 1) as u32,
            expected_resources: vec![],
        });
        if i > 0 {
            kc.add_connection(StepConnection {
                from_step: steps[i - 1].0.into(),
                to_step: id.to_string(),
                data_flow: steps[i - 1].3.into(),
                description: format!("{} → {}", steps[i - 1].0, id),
                alternatives: vec![],
            });
        }
    }
    kc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_chain_manifest() {
        let manifest = secret_chain_manifest();
        assert_eq!(manifest.cases.len(), 4);
        assert_eq!(manifest.cases[0].expected_cwe, "CWE-532");
    }

    #[test]
    fn test_catalog_snapshot() {
        let manifest = catalog_snapshot_manifest();
        assert!(manifest.cases.len() > 200, "Should have 200+ CWE cases");
    }

    #[test]
    fn test_nationfirst_load() {
        let path = "../../data/eval/eval-a-nationfirst.json";
        let json = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("required eval fixture {path} unreadable: {e}"));
        assert!(!json.is_empty(), "required eval fixture {path} is empty");
        let manifest = nationfirst_manifest(&json).unwrap();
        assert!(!manifest.cases.is_empty());
    }

    #[test]
    fn test_ridgeline_load() {
        let path = "../../data/eval/eval-b-ridgeline.json";
        let json = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("required eval fixture {path} unreadable: {e}"));
        assert!(!json.is_empty(), "required eval fixture {path} is empty");
        let manifest = ridgeline_manifest(&json).unwrap();
        assert!(!manifest.cases.is_empty());
    }
}
