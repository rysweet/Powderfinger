//! L11: Ridgeline killchain generation — validates the full pipeline for
//! cloud-native MSecADAPT Eval B killchains with advanced identity attacks.

use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::TerrainPlanner;
use pf_types::{KillchainPhase, Weakness};

fn technique_to_cwe(technique: &str) -> &'static str {
    match technique {
        "T1078.004" => "CWE-287",
        "T1087.004" | "T1069.003" | "T1082" => "CWE-200",
        "T1114.002" => "CWE-862",
        "T1098" | "T1098.001" => "CWE-284",
        "T1550.001" => "CWE-287",
        "T1136" | "T1136.003" => "CWE-284",
        "T1552" | "T1552.004" => "CWE-522",
        "T1528" | "T1567" => "CWE-522",
        "T1659" => "CWE-94",
        "T1548" => "CWE-269",
        "T1651" => "CWE-285",
        _ => "CWE-284",
    }
}

fn phase_from_str(s: &str) -> KillchainPhase {
    match s {
        "initial_access" => KillchainPhase::InitialAccess,
        "discovery" => KillchainPhase::Discovery,
        "persistence" => KillchainPhase::Persistence,
        "privilege_escalation" => KillchainPhase::PrivilegeEscalation,
        "credential_access" => KillchainPhase::CredentialAccess,
        "lateral_movement" => KillchainPhase::LateralMovement,
        "execution" => KillchainPhase::Execution,
        "collection" => KillchainPhase::Collection,
        "exfiltration" => KillchainPhase::Exfiltration,
        "defense_evasion" => KillchainPhase::DefenseEvasion,
        "impact" => KillchainPhase::Impact,
        other => KillchainPhase::Custom(other.to_string()),
    }
}

fn weakness_from_cwe(
    cwe_id: &str,
    name: &str,
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
) -> Weakness {
    let plan = planner.plan_for_cwe(cwe_id);
    let template = generator.generate(&plan);
    let mut w = Weakness::new(name, format!("Weakness based on {cwe_id}")).with_cwe(cwe_id);
    w.terraform_template = Some(template);
    w.resource_plan = Some(plan);
    w
}

/// Ridgeline killchain definitions.
#[allow(clippy::type_complexity)]
fn ridgeline_chains() -> Vec<(
    &'static str,
    &'static str,
    Vec<(&'static str, &'static str)>,
)> {
    vec![
        (
            "S2-EX-01",
            "Direct Shared Mailbox Access via Delegate Permissions",
            vec![
                ("T1078.004", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "collection"),
            ],
        ),
        (
            "S2-EX-02",
            "Email Exfiltration via App Registration Ownership Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1098", "persistence"),
                ("T1550.001", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "exfiltration"),
            ],
        ),
        (
            "S2-PA-01",
            "Persistent Global Admin Access via PIM Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1548", "privilege_escalation"),
                ("T1098", "credential_access"),
                ("T1098", "persistence"),
                ("T1136", "persistence"),
                ("T1136", "privilege_escalation"),
            ],
        ),
        (
            "S2-PA-02",
            "Entra ID Tenant Takeover via Group Ownership and Role Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1069.003", "discovery"),
                ("T1098", "privilege_escalation"),
                ("T1098", "persistence"),
                ("T1550.001", "lateral_movement"),
                ("T1069.003", "discovery"),
                ("T1548", "privilege_escalation"),
                ("T1098", "privilege_escalation"),
            ],
        ),
        (
            "S2-KV-01",
            "Key Vault Secrets Exfiltration via Access Policy Manipulation",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1098", "privilege_escalation"),
                ("T1552.004", "exfiltration"),
            ],
        ),
        (
            "S2-KV-02",
            "Key Vault Secrets via VM Managed Identity Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1651", "execution"),
                ("T1528", "credential_access"),
                ("T1087.004", "discovery"),
                ("T1082", "discovery"),
                ("T1552", "exfiltration"),
            ],
        ),
    ]
}

// --- Tests ---

/// L11: Parse all 6 Ridgeline killchains and map techniques to CWEs.
#[test]
fn eval_l11_ridgeline_technique_to_cwe_mapping() {
    let catalog = embedded_catalog();
    for (id, _name, steps) in ridgeline_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = technique_to_cwe(technique);
            assert!(
                catalog.get(cwe_id).is_some(),
                "Chain {id}: technique {technique} maps to {cwe_id} which must exist"
            );
        }
    }
}

/// L11: Generate resource plans for all Ridgeline steps.
#[test]
fn eval_l11_ridgeline_terrain_plans() {
    let planner = TerrainPlanner::new();
    for (id, _name, steps) in ridgeline_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = technique_to_cwe(technique);
            let plan = planner.plan_for_cwe(cwe_id);
            assert!(
                !plan.resources.is_empty(),
                "Chain {id}: {cwe_id} must produce a resource plan"
            );
        }
    }
}

/// L11: Generate Terraform for all Ridgeline steps.
#[test]
fn eval_l11_ridgeline_terraform_generation() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    for (id, _name, steps) in ridgeline_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = technique_to_cwe(technique);
            let plan = planner.plan_for_cwe(cwe_id);
            let template = generator.generate(&plan);
            assert!(
                !template.main_tf.is_empty(),
                "Chain {id}: {cwe_id} terraform must not be empty"
            );
            assert!(
                template.main_tf.contains("resource"),
                "Chain {id}: {cwe_id} terraform must have resource blocks"
            );
        }
    }
}

/// L11: Compose each Ridgeline killchain end-to-end.
#[test]
fn eval_l11_compose_ridgeline_killchains() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    for (id, name, steps) in ridgeline_chains() {
        let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
            .iter()
            .map(|(technique, phase)| {
                let cwe_id = technique_to_cwe(technique);
                let step_name = format!("{id}/{technique}");
                let w = weakness_from_cwe(cwe_id, &step_name, &planner, &generator);
                (w, phase_from_str(phase))
            })
            .collect();

        let expected_steps = weakness_steps.len();
        let killchain = composer
            .compose(name, &format!("Ridgeline {id}"), weakness_steps)
            .unwrap_or_else(|e| panic!("Chain {id} composition failed: {e}"));

        assert_eq!(
            killchain.step_count(),
            expected_steps,
            "Chain {id}: expected {expected_steps} steps"
        );
        assert!(killchain.is_deployable(), "Chain {id}: must be deployable");
        assert_eq!(
            killchain.connections.len(),
            expected_steps - 1,
            "Chain {id}: connections = steps - 1"
        );
    }
}

/// L11: PIM abuse chain (S2-PA-01) has privilege escalation steps.
#[test]
fn eval_l11_pim_abuse_chain_phases() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let (_, name, steps) = &ridgeline_chains()[2]; // S2-PA-01
    let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
        .iter()
        .map(|(technique, phase)| {
            let cwe_id = technique_to_cwe(technique);
            let w = weakness_from_cwe(cwe_id, technique, &planner, &generator);
            (w, phase_from_str(phase))
        })
        .collect();

    let killchain = composer
        .compose(name, "PIM abuse test", weakness_steps)
        .expect("compose");

    let phases: Vec<&KillchainPhase> = killchain.steps.iter().map(|s| &s.phase).collect();
    assert!(
        phases.contains(&&KillchainPhase::PrivilegeEscalation),
        "PIM chain must include privilege escalation"
    );
    assert_eq!(killchain.step_count(), 7, "S2-PA-01 has 7 steps");
}

/// L11: Group ownership chain (S2-PA-02) is the longest at 9 steps.
#[test]
fn eval_l11_group_ownership_chain_length() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let (_, name, steps) = &ridgeline_chains()[3]; // S2-PA-02
    let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
        .iter()
        .map(|(technique, phase)| {
            let cwe_id = technique_to_cwe(technique);
            let w = weakness_from_cwe(cwe_id, technique, &planner, &generator);
            (w, phase_from_str(phase))
        })
        .collect();

    let killchain = composer
        .compose(name, "Group ownership test", weakness_steps)
        .expect("compose");

    assert_eq!(killchain.step_count(), 9, "S2-PA-02 has 9 steps");
    assert_eq!(killchain.connections.len(), 8, "9 steps → 8 connections");
}

/// L11: Ridgeline chains populate catalog with all 6 entries.
#[test]
fn eval_l11_ridgeline_catalog_population() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();
    let mut catalog = TemplateCatalog::new();

    for (id, name, steps) in ridgeline_chains() {
        let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
            .iter()
            .map(|(technique, phase)| {
                let cwe_id = technique_to_cwe(technique);
                let w = weakness_from_cwe(cwe_id, technique, &planner, &generator);
                (w, phase_from_str(phase))
            })
            .collect();

        let killchain = composer
            .compose(name, &format!("Ridgeline {id}"), weakness_steps)
            .expect("compose");
        let merged = composer.merge_templates(&killchain).expect("merge");

        let entry = CatalogEntry::new(
            CatalogEntryKind::Killchain,
            name,
            format!("Ridgeline {id}"),
            merged,
        )
        .with_cwes(killchain.cwe_ids());
        catalog.insert(entry);
    }

    assert_eq!(catalog.len(), 6, "All 6 Ridgeline chains in catalog");
}
