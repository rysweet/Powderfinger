//! Evaluation framework runner.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_cwe::{CweSearch, embedded_catalog};
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::killchain::KillchainPhase;
use pf_types::weakness::Weakness;

/// Run evaluation framework
pub fn eval(max_level: u8) -> Result<()> {
    use pf_eval::levels::EvalLevel;
    use pf_eval::runner::{EvalResult, EvalRunner};

    let mut runner = EvalRunner::new();
    let levels = [
        (
            1,
            EvalLevel::L1CweLookup,
            eval_l1 as fn() -> (usize, usize, Vec<String>),
        ),
        (2, EvalLevel::L2CweAnalysis, eval_l2),
        (3, EvalLevel::L3ResourcePlanning, eval_l3),
        (5, EvalLevel::L5TerraformGeneration, eval_l5),
        (9, EvalLevel::L9KillchainComposition, eval_l9),
    ];

    println!("=== Powderfinger Evaluation (up to L{max_level}) ===\n");

    for (num, level, test_fn) in &levels {
        if *num > max_level {
            break;
        }
        let (total, passed, details) = test_fn();
        let ok = passed == total;
        runner.record_result(EvalResult {
            level: *level,
            passed: ok,
            total_tests: total,
            passed_tests: passed,
            failed_tests: total - passed,
            details: details.clone(),
            timestamp: chrono::Utc::now(),
        });
        let status = if ok { "PASS ✓" } else { "FAIL ✗" };
        println!("  {level}: {status} ({passed}/{total})");
        for d in &details {
            println!("    {d}");
        }
    }

    if let Some(highest) = runner.highest_passing_level() {
        println!("\nHighest passing level: {highest}");
    }
    Ok(())
}

fn eval_l1() -> (usize, usize, Vec<String>) {
    let catalog = embedded_catalog();
    let cwes = [
        "CWE-532", "CWE-522", "CWE-269", "CWE-94", "CWE-79", "CWE-89", "CWE-200", "CWE-284",
        "CWE-287", "CWE-798",
    ];
    let mut passed = 0;
    for cwe_id in &cwes {
        if catalog.get(cwe_id).is_some() {
            passed += 1;
        }
    }
    (
        cwes.len(),
        passed,
        vec![format!("{passed}/{} CWE lookups", cwes.len())],
    )
}

fn eval_l2() -> (usize, usize, Vec<String>) {
    let catalog = embedded_catalog();
    let search = CweSearch::new(catalog);
    let tests = [
        ("injection", "CWE-89"),
        ("credential", "CWE-522"),
        ("log", "CWE-532"),
        ("privilege", "CWE-269"),
    ];
    let mut passed = 0;
    for (keyword, expected) in &tests {
        let results = search.by_keyword(keyword);
        if results.iter().any(|e| e.id == *expected) {
            passed += 1;
        }
    }
    (
        tests.len(),
        passed,
        vec![format!("{passed}/{} keyword searches", tests.len())],
    )
}

fn eval_l3() -> (usize, usize, Vec<String>) {
    let planner = TerrainPlanner::new();
    let cwes = [
        "CWE-532", "CWE-522", "CWE-269", "CWE-94", "CWE-79", "CWE-89",
    ];
    let mut passed = 0;
    for cwe_id in &cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        if !plan.resources.is_empty() {
            passed += 1;
        }
    }
    (
        cwes.len(),
        passed,
        vec![format!("{passed}/{} terrain plans", cwes.len())],
    )
}

fn eval_l5() -> (usize, usize, Vec<String>) {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let cwes = ["CWE-532", "CWE-522", "CWE-269", "CWE-94"];
    let mut passed = 0;
    for cwe_id in &cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);
        if !template.main_tf.is_empty() && template.main_tf.contains("resource") {
            passed += 1;
        }
    }
    (
        cwes.len(),
        passed,
        vec![format!("{passed}/{} terraform generations", cwes.len())],
    )
}

fn eval_l9() -> (usize, usize, Vec<String>) {
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let cwes = vec![
        ("CWE-532", "Log Exposure", KillchainPhase::InitialAccess),
        ("CWE-522", "Weak Creds", KillchainPhase::CredentialAccess),
        (
            "CWE-269",
            "Privilege Mgmt",
            KillchainPhase::PrivilegeEscalation,
        ),
        ("CWE-94", "Code Injection", KillchainPhase::Execution),
    ];

    let mut steps = Vec::new();
    for (cwe_id, name, phase) in &cwes {
        let plan = planner.plan_for_cwe(cwe_id);
        let template = generator.generate(&plan);
        let mut w = Weakness::new(*name, "test").with_cwe(*cwe_id);
        w.terraform_template = Some(template);
        w.resource_plan = Some(plan);
        steps.push((w, phase.clone()));
    }

    let kc = composer.compose("Secret Chain", "E2E test", steps);
    let compose_ok = kc.as_ref().is_ok_and(|k| k.step_count() == 4);
    let merge_ok = kc
        .as_ref()
        .ok()
        .and_then(|k| composer.merge_templates(k).ok())
        .is_some_and(|t| !t.main_tf.is_empty());

    let passed = usize::from(compose_ok) + usize::from(merge_ok);
    (
        2,
        passed,
        vec![
            format!("Composition: {}", if compose_ok { "ok" } else { "FAIL" }),
            format!("Merge: {}", if merge_ok { "ok" } else { "FAIL" }),
        ],
    )
}
