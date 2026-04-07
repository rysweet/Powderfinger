use pf_cwe::embedded_catalog;
use pf_terrain::planner::TerrainPlanner;

/// L3: CWE-532 → resource plan includes expected resources
#[test]
fn eval_l3_cwe532_resource_plan() {
    let catalog = embedded_catalog();
    let _entry = catalog.get("CWE-532").unwrap();
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-532");

    assert!(
        !plan.resources.is_empty(),
        "CWE-532 should produce a resource plan"
    );

    let resource_types: Vec<String> = plan
        .resources
        .iter()
        .map(|r| format!("{:?}", r.resource_type))
        .collect();
    let joined = resource_types.join(", ");

    // CWE-532 (log exposure) needs at minimum a web app and logging
    assert!(
        resource_types.iter().any(|t: &String| t.contains("WebApp")
            || t.contains("LogAnalytics")
            || t.contains("KeyVault")),
        "CWE-532 plan should include WebApp/LogAnalytics/KeyVault, got: {joined}"
    );
}

/// L3: CWE-522 → resource plan for credential weakness
#[test]
fn eval_l3_cwe522_resource_plan() {
    let catalog = embedded_catalog();
    let _entry = catalog.get("CWE-522").unwrap();
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-522");

    assert!(
        !plan.resources.is_empty(),
        "CWE-522 should produce resources"
    );
}

/// L3: CWE-269 → privilege management resources
#[test]
fn eval_l3_cwe269_resource_plan() {
    let catalog = embedded_catalog();
    let _entry = catalog.get("CWE-269").unwrap();
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-269");

    assert!(
        !plan.resources.is_empty(),
        "CWE-269 should produce resources for privilege testing"
    );
}

/// L3: CWE-94 → code injection resources
#[test]
fn eval_l3_cwe94_resource_plan() {
    let catalog = embedded_catalog();
    let _entry = catalog.get("CWE-94").unwrap();
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-94");

    assert!(
        !plan.resources.is_empty(),
        "CWE-94 should produce resources for code injection"
    );
}

/// L3: All critical CWEs produce non-empty resource plans
#[test]
fn eval_l3_all_critical_cwes_produce_plans() {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();

    let critical_cwes = vec![
        "CWE-532", "CWE-522", "CWE-269", "CWE-94", "CWE-79", "CWE-89",
    ];

    for cwe_id in &critical_cwes {
        if catalog.get(cwe_id).is_some() {
            let plan = planner.plan_for_cwe(cwe_id);
            assert!(
                !plan.resources.is_empty(),
                "{cwe_id} should produce a non-empty resource plan"
            );
        }
    }
}
