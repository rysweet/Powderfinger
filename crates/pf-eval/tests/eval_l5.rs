use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;

/// L5: CWE-532 → full terraform generation pipeline
#[test]
fn eval_l5_cwe532_terraform_generation() {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-532");
    assert!(!plan.resources.is_empty());

    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);

    assert!(!template.main_tf.is_empty(), "Should generate main.tf");
    assert!(
        template.main_tf.contains("resource"),
        "main.tf should contain resource blocks"
    );
}

/// L5: CWE-522 terraform generation
#[test]
fn eval_l5_cwe522_terraform_generation() {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-522");
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);

    assert!(!template.main_tf.is_empty());
    assert!(template.main_tf.contains("resource"));
}

/// L5: CWE-269 terraform generation
#[test]
fn eval_l5_cwe269_terraform_generation() {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-269");
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);

    assert!(!template.main_tf.is_empty());
}

/// L5: CWE-94 terraform generation
#[test]
fn eval_l5_cwe94_terraform_generation() {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-94");
    let generator = TerraformGenerator::new();
    let template = generator.generate(&plan);

    assert!(!template.main_tf.is_empty());
}

/// L5: Full pipeline — CWE lookup → terrain plan → terraform for all killchain CWEs
#[test]
fn eval_l5_full_pipeline_secret_chain() {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();

    // The "secret chain" killchain: CWE-532 → CWE-522 → CWE-269 → CWE-94
    let chain_cwes = ["CWE-532", "CWE-522", "CWE-269", "CWE-94"];

    for cwe_id in &chain_cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        assert!(!plan.resources.is_empty(), "{cwe_id}: empty resource plan");

        let template = generator.generate(&plan);
        assert!(
            !template.main_tf.is_empty(),
            "{cwe_id}: empty terraform output"
        );
        assert!(
            template.main_tf.contains("resource"),
            "{cwe_id}: terraform missing resource blocks"
        );
    }
}
