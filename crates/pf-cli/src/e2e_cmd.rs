//! CLI handler for the `powderfinger e2e` subcommand.

use anyhow::Result;
use pf_investigate::scanner::StaticScanner;
use pf_workflow::e2e::{self, E2eResult};

/// Run the full E2E closed-loop pipeline for a single CWE.
///
/// Connects Powderfinger's two halves:
///   terrain → terraform → bridge → scanner → detection check
fn run_pipeline(cwe_id: &str) -> Result<E2eResult> {
    let (plan, template, azure_resources) = e2e::generate_for_cwe(cwe_id)?;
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

    Ok(E2eResult {
        cwe_id: cwe_id.to_string(),
        terrain_generated,
        terraform_generated,
        scanner_detected,
        score,
        resource_count,
        finding_count,
        findings: cwe_findings,
        terraform_lines,
    })
}

/// Run the E2E closed-loop pipeline for a single CWE and print results.
pub fn run_single(cwe_id: &str) -> Result<()> {
    println!("Running E2E pipeline for {cwe_id} …\n");

    let result = run_pipeline(cwe_id)?;

    println!("  Terrain generated : {}", bool_icon(result.terrain_generated));
    println!("  Resources         : {}", result.resource_count);
    println!("  Terraform lines   : {}", result.terraform_lines);
    println!(
        "  Terraform generated: {}",
        bool_icon(result.terraform_generated)
    );
    println!("  Scanner detected  : {}", bool_icon(result.scanner_detected));
    println!("  Findings          : {}", result.finding_count);
    println!("  Score             : {:.1}%", result.score * 100.0);

    if !result.findings.is_empty() {
        println!("\n  Findings:");
        for f in &result.findings {
            println!("    [{:?}] {} — {}", f.severity, f.title, f.evidence);
        }
    }

    Ok(())
}

/// Run the E2E pipeline for multiple CWEs and print a summary table.
pub fn run_batch(cwe_ids: &[String]) -> Result<()> {
    println!(
        "{:<12} {:>8} {:>10} {:>10} {:>8}",
        "CWE", "Terrain", "Terraform", "Detected", "Score"
    );
    println!("{}", "-".repeat(54));

    let mut total = 0usize;
    let mut detected = 0usize;
    let mut score_sum = 0.0f64;

    for cwe_id in cwe_ids {
        let result = run_pipeline(cwe_id).unwrap_or_else(|_| E2eResult {
            cwe_id: cwe_id.clone(),
            terrain_generated: false,
            terraform_generated: false,
            scanner_detected: false,
            score: 0.0,
            resource_count: 0,
            finding_count: 0,
            findings: vec![],
            terraform_lines: 0,
        });
        println!(
            "{:<12} {:>8} {:>10} {:>10} {:>7.0}%",
            result.cwe_id,
            bool_icon(result.terrain_generated),
            bool_icon(result.terraform_generated),
            bool_icon(result.scanner_detected),
            result.score * 100.0,
        );
        total += 1;
        if result.scanner_detected {
            detected += 1;
        }
        score_sum += result.score;
    }

    println!("{}", "-".repeat(54));
    let overall = if total > 0 {
        score_sum / total as f64
    } else {
        0.0
    };
    println!(
        "Total: {} | Detected: {} | Score: {:.1}%",
        total,
        detected,
        overall * 100.0,
    );
    Ok(())
}

/// List CWE IDs that exist in both terrain and scanner rules.
pub fn list_overlap() -> Result<()> {
    let terrain_cwes: std::collections::HashSet<String> = pf_terrain::rules::supported_cwes()
        .into_iter()
        .map(String::from)
        .collect();

    // Probe scanner with empty resources of various types to collect CWE IDs
    let scanner = StaticScanner::new();
    let types = [
        "Microsoft.KeyVault/vaults",
        "Microsoft.Web/sites",
        "Microsoft.Storage/storageAccounts",
        "Microsoft.OperationalInsights/workspaces",
        "Microsoft.Authorization/roleAssignments",
        "Microsoft.Network/networkSecurityGroups",
        "Microsoft.Sql/servers",
        "Microsoft.Network/publicIPAddresses",
        "Microsoft.Compute/virtualMachines",
        "generic",
    ];
    let probe_resources: Vec<pf_agent::context::AzureResource> = types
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
    let scanner_cwes: std::collections::HashSet<String> = scanner
        .scan(&probe_resources)
        .into_iter()
        .map(|f| f.cwe_id)
        .collect();

    let mut overlap: Vec<String> = terrain_cwes
        .intersection(&scanner_cwes)
        .cloned()
        .collect();
    overlap.sort();

    println!(
        "CWEs in both terrain rules and scanner rules ({}):\n",
        overlap.len()
    );
    for (i, cwe) in overlap.iter().enumerate() {
        if i > 0 && i % 10 == 0 {
            println!();
        }
        print!("{cwe:<12}");
    }
    println!();
    Ok(())
}

fn bool_icon(b: bool) -> &'static str {
    if b {
        "✓"
    } else {
        "✗"
    }
}
