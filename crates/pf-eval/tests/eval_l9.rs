use pf_composer::KillchainComposer;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Weakness;

/// Build a weakness with full terraform template from CWE ID
fn weakness_from_cwe(
    cwe_id: &str,
    name: &str,
    planner: &TerrainPlanner,
    generator: &TerraformGenerator,
) -> Weakness {
    let plan = planner.plan_for_cwe(cwe_id);
    let template = generator.generate(&plan);
    let mut w = Weakness::new(name, &format!("Weakness based on {cwe_id}")).with_cwe(cwe_id);
    w.terraform_template = Some(template);
    w.resource_plan = Some(plan);
    w
}

/// L9: Compose the "secret chain" killchain (CWE-532 → CWE-522 → CWE-269 → CWE-94)
#[test]
fn eval_l9_compose_secret_chain() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let steps = vec![
        (
            weakness_from_cwe("CWE-532", "Secret in Logs", &planner, &generator),
            KillchainPhase::InitialAccess,
        ),
        (
            weakness_from_cwe("CWE-522", "Weak Key Vault Access", &planner, &generator),
            KillchainPhase::CredentialAccess,
        ),
        (
            weakness_from_cwe("CWE-269", "Over-privileged Identity", &planner, &generator),
            KillchainPhase::PrivilegeEscalation,
        ),
        (
            weakness_from_cwe("CWE-94", "Code Injection in WebApp", &planner, &generator),
            KillchainPhase::Execution,
        ),
    ];

    let killchain = composer
        .compose(
            "Secret Chain",
            "Secret in logs → pull from KV → move to webapp → exploit vuln",
            steps,
        )
        .expect("Should compose killchain");

    assert_eq!(killchain.step_count(), 4);
    assert_eq!(killchain.connections.len(), 3);
    assert_eq!(
        killchain.cwe_ids(),
        vec!["CWE-532", "CWE-522", "CWE-269", "CWE-94"]
    );

    // All steps should be deployable (have terraform templates)
    assert!(killchain.is_deployable(), "Killchain should be deployable");
}

/// L9: Merged template contains all steps
#[test]
fn eval_l9_merged_template_has_all_steps() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let steps = vec![
        (
            weakness_from_cwe("CWE-532", "Log Exposure", &planner, &generator),
            KillchainPhase::InitialAccess,
        ),
        (
            weakness_from_cwe("CWE-522", "Weak Creds", &planner, &generator),
            KillchainPhase::CredentialAccess,
        ),
    ];

    let killchain = composer
        .compose("Two Step", "test", steps)
        .expect("Should compose");

    let merged = composer.merge_templates(&killchain).expect("Should merge");

    assert!(
        merged.main_tf.contains("Step 1"),
        "Should have Step 1 marker"
    );
    assert!(
        merged.main_tf.contains("Step 2"),
        "Should have Step 2 marker"
    );
    assert!(
        merged.main_tf.contains("resource"),
        "Merged template should have resource blocks"
    );
}

/// L9: Validation dry-run of composed killchain
#[test]
fn eval_l9_validation_dry_run() {
    use pf_validator::Validator;

    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();
    let validator = Validator::new();

    let steps = vec![
        (
            weakness_from_cwe("CWE-532", "Log Exposure", &planner, &generator),
            KillchainPhase::InitialAccess,
        ),
        (
            weakness_from_cwe("CWE-522", "Weak Creds", &planner, &generator),
            KillchainPhase::CredentialAccess,
        ),
    ];

    let killchain = composer.compose("Val Test", "test", steps).unwrap();

    let probes = validator.plan_probes(&killchain);
    assert!(probes.len() >= 3, "Should have probes for both CWEs");

    let report = validator.dry_run(&killchain).unwrap();
    assert!(
        report.fail_count() > 0,
        "Dry run should show failures (not executed)"
    );
}
