//! L10: Nationfirst killchain generation — validates the full pipeline for
//! identity-centric MSecADAPT Eval A killchains.

use pf_catalog::{CatalogEntry, CatalogEntryKind, TemplateCatalog};
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::TerrainPlanner;
use pf_types::{KillchainPhase, Weakness};

/// Map MITRE ATT&CK techniques to the closest CWE in our catalog.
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

/// Map JSON phase strings to KillchainPhase.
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

/// Build a Weakness from a CWE through the full pipeline.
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

/// Nationfirst killchain definitions: (id, name, steps as (technique, phase)).
#[allow(clippy::type_complexity)]
fn nationfirst_chains() -> Vec<(
    &'static str,
    &'static str,
    Vec<(&'static str, &'static str)>,
)> {
    vec![
        (
            "S1-EX-01",
            "Direct Mailbox Access via Delegate Permissions",
            vec![
                ("T1078.004", "initial_access"),
                ("T1087.004", "discovery"),
                ("T1114.002", "collection"),
            ],
        ),
        (
            "S1-EX-02",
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
            "S1-PA-01",
            "Persistent Global Admin Access via Direct Role Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1136.003", "persistence"),
                ("T1136.003", "privilege_escalation"),
                ("T1098.001", "persistence"),
            ],
        ),
        (
            "S1-PA-02",
            "Entra ID Tenant Takeover via Scoped Application Administrator Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1098", "persistence"),
                ("T1550.001", "lateral_movement"),
                ("T1069.003", "discovery"),
                ("T1136.003", "persistence"),
                ("T1098", "privilege_escalation"),
            ],
        ),
        (
            "S1-KV-01",
            "Key Vault Secrets Exfiltration via Group Role Assignment",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1552.004", "exfiltration"),
            ],
        ),
        (
            "S1-KV-02",
            "Key Vault Secrets via Logic App Managed Identity Abuse",
            vec![
                ("T1078.004", "initial_access"),
                ("T1069.003", "discovery"),
                ("T1082", "discovery"),
                ("T1659", "execution"),
                ("T1528", "credential_access"),
                ("T1087.004", "discovery"),
                ("T1082", "discovery"),
                ("T1552", "exfiltration"),
            ],
        ),
    ]
}

// --- Tests ---

/// L10: Parse all 6 Nationfirst killchains and map techniques to CWEs.
#[test]
fn eval_l10_nationfirst_technique_to_cwe_mapping() {
    let catalog = embedded_catalog();
    for (id, _name, steps) in nationfirst_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = technique_to_cwe(technique);
            assert!(
                catalog.get(cwe_id).is_some(),
                "Chain {id}: technique {technique} maps to {cwe_id} which must exist in catalog"
            );
        }
    }
}

/// L10: Generate terrain/resource plans for all Nationfirst CWEs.
#[test]
fn eval_l10_nationfirst_terrain_plans() {
    let planner = TerrainPlanner::new();
    for (id, _name, steps) in nationfirst_chains() {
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

/// L10: Generate Terraform templates for all identity-based Nationfirst steps.
#[test]
fn eval_l10_nationfirst_terraform_generation() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    for (id, _name, steps) in nationfirst_chains() {
        for (technique, _phase) in &steps {
            let cwe_id = technique_to_cwe(technique);
            let plan = planner.plan_for_cwe(cwe_id);
            let template = generator.generate(&plan);
            assert!(
                !template.main_tf.is_empty(),
                "Chain {id}: {cwe_id} must produce terraform"
            );
            assert!(
                template.main_tf.contains("resource"),
                "Chain {id}: {cwe_id} terraform must have resource blocks"
            );
        }
    }
}

/// L10: Compose each Nationfirst killchain end-to-end.
#[test]
fn eval_l10_compose_nationfirst_killchains() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    for (id, name, steps) in nationfirst_chains() {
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
            .compose(name, &format!("Nationfirst {id}"), weakness_steps)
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

/// L10: Merged templates for each Nationfirst chain are non-empty.
#[test]
fn eval_l10_nationfirst_merged_templates() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    for (id, name, steps) in nationfirst_chains() {
        let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
            .iter()
            .map(|(technique, phase)| {
                let cwe_id = technique_to_cwe(technique);
                let w = weakness_from_cwe(cwe_id, technique, &planner, &generator);
                (w, phase_from_str(phase))
            })
            .collect();

        let killchain = composer
            .compose(name, &format!("Nationfirst {id}"), weakness_steps)
            .expect("compose");
        let merged = composer
            .merge_templates(&killchain)
            .unwrap_or_else(|e| panic!("Chain {id} merge failed: {e}"));

        assert!(
            merged.main_tf.contains("Step 1"),
            "Chain {id}: merged must have Step 1"
        );
        assert!(
            merged.main_tf.contains(&format!("Step {}", steps.len())),
            "Chain {id}: merged must have last step marker"
        );
    }
}

/// L10: Nationfirst chains populate a template catalog.
#[test]
fn eval_l10_nationfirst_catalog_population() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();
    let mut catalog = TemplateCatalog::new();

    for (id, name, steps) in nationfirst_chains() {
        let weakness_steps: Vec<(Weakness, KillchainPhase)> = steps
            .iter()
            .map(|(technique, phase)| {
                let cwe_id = technique_to_cwe(technique);
                let w = weakness_from_cwe(cwe_id, technique, &planner, &generator);
                (w, phase_from_str(phase))
            })
            .collect();

        let killchain = composer
            .compose(name, &format!("Nationfirst {id}"), weakness_steps)
            .expect("compose");
        let merged = composer.merge_templates(&killchain).expect("merge");

        let entry = CatalogEntry::new(
            CatalogEntryKind::Killchain,
            name,
            format!("Nationfirst {id}"),
            merged,
        )
        .with_cwes(killchain.cwe_ids());
        let hash = catalog.insert(entry);
        assert!(
            !hash.is_empty(),
            "Chain {id}: catalog hash must be non-empty"
        );
    }

    assert_eq!(catalog.len(), 6, "All 6 Nationfirst chains in catalog");
    let kc_entries = catalog.find_by_kind(&CatalogEntryKind::Killchain);
    assert_eq!(kc_entries.len(), 6);
}
