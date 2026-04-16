//! Integration tests for the E2E closed-loop pipeline.
//!
//! Exercises the full pipeline: terrain → terraform → bridge → scanner →
//! detection check. Lives under pf-cli because the integration requires
//! both pf-workflow (bridge) and pf-investigate (scanner).

use pf_investigate::scanner::StaticScanner;
use pf_workflow::e2e;

/// Helper: run the full pipeline for a CWE and return an E2eResult.
fn run_pipeline(cwe_id: &str) -> e2e::E2eResult {
    let (plan, template, azure_resources) =
        e2e::generate_for_cwe(cwe_id).expect("generate_for_cwe should succeed");

    let terrain_generated = !plan.resources.is_empty();
    let terraform_generated = !template.main_tf.is_empty();
    let terraform_lines = template.main_tf.lines().count();
    let resource_count = azure_resources.len();

    let scanner = StaticScanner::new();
    let all_findings = scanner.scan(&azure_resources);
    let cwe_findings: Vec<_> = all_findings
        .into_iter()
        .filter(|f| f.cwe_id == cwe_id)
        .collect();
    let scanner_detected = !cwe_findings.is_empty();
    let finding_count = cwe_findings.len();

    let score = if terrain_generated { 0.3 } else { 0.0 }
        + if terraform_generated { 0.3 } else { 0.0 }
        + if scanner_detected { 0.4 } else { 0.0 };

    e2e::E2eResult {
        cwe_id: cwe_id.to_string(),
        terrain_generated,
        terraform_generated,
        scanner_detected,
        score,
        resource_count,
        finding_count,
        findings: cwe_findings,
        terraform_lines,
    }
}

// CWE-532: Log retention below 90 days
#[test]
fn e2e_cwe_532_log_retention() {
    let r = run_pipeline("CWE-532");
    assert!(r.terrain_generated, "terrain should generate resources");
    assert!(r.terraform_generated, "terraform HCL should be generated");
    assert!(r.terraform_lines > 0);
    assert!(
        r.scanner_detected,
        "scanner should detect CWE-532 (retention_in_days=30 < 90)"
    );
    assert!(r.score > 0.9);
}

// CWE-798: Hard-coded credentials in app settings
#[test]
fn e2e_cwe_798_hardcoded_credentials() {
    let r = run_pipeline("CWE-798");
    assert!(r.terrain_generated);
    assert!(r.terraform_generated);
    assert!(
        r.scanner_detected,
        "scanner should detect CWE-798 (hardcoded DB_PASSWORD)"
    );
    assert!(r.score > 0.9);
}

// CWE-522: Insufficiently protected credentials (KeyVault)
#[test]
fn e2e_cwe_522_key_vault_protection() {
    let r = run_pipeline("CWE-522");
    assert!(r.terrain_generated);
    assert!(r.terraform_generated);
    assert!(
        r.score >= 0.6,
        "at least terrain+terraform should pass (score={})",
        r.score
    );
}

// Batch: verify at least 3 CWEs pass terrain+terraform
#[test]
fn e2e_batch_three_cwes() {
    let cwes = ["CWE-532", "CWE-798", "CWE-522"];
    let results: Vec<_> = cwes.iter().map(|id| run_pipeline(id)).collect();
    assert_eq!(results.len(), 3);
    for r in &results {
        assert!(r.terrain_generated, "{} terrain failed", r.cwe_id);
        assert!(r.terraform_generated, "{} terraform failed", r.cwe_id);
    }
    let detected = results.iter().filter(|r| r.scanner_detected).count();
    assert!(
        detected >= 2,
        "at least 2/3 CWEs should be scanner-detected, got {detected}"
    );
}

// Verify overlapping CWEs exist between terrain and scanner
#[test]
fn e2e_overlap_exists() {
    let terrain_cwes: std::collections::HashSet<String> = pf_terrain::rules::supported_cwes()
        .into_iter()
        .map(String::from)
        .collect();

    let scanner = StaticScanner::new();
    let types = [
        "Microsoft.KeyVault/vaults",
        "Microsoft.Web/sites",
        "Microsoft.Storage/storageAccounts",
        "Microsoft.OperationalInsights/workspaces",
        "Microsoft.Authorization/roleAssignments",
        "Microsoft.Network/networkSecurityGroups",
    ];
    let probe: Vec<pf_agent::context::AzureResource> = types
        .iter()
        .map(|t| pf_agent::context::AzureResource {
            resource_id: format!("/probe/{t}"),
            resource_type: t.to_string(),
            name: "probe".into(),
            resource_group: "rg".into(),
            location: "eastus".into(),
            properties: std::collections::HashMap::new(),
        })
        .collect();
    let scanner_cwes: std::collections::HashSet<String> =
        scanner.scan(&probe).into_iter().map(|f| f.cwe_id).collect();
    let overlap: Vec<_> = terrain_cwes.intersection(&scanner_cwes).collect();
    assert!(
        overlap.len() >= 5,
        "expected ≥5 overlapping CWEs, got {}",
        overlap.len()
    );
}
