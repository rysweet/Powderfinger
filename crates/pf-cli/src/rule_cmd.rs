//! `powderfinger rule …` subcommand — scaffolds new terrain/scanner rules and
//! lists coverage tier per CWE.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use pf_cwe::embedded_catalog;
use pf_investigate::scanner_rules::default_rules;
use pf_rule_scaffold::list::{Tier, build_rows};
use pf_rule_scaffold::{ScaffoldPlan, ScaffoldRequest, Severity};
use pf_terrain::rules::supported_cwes;

/// Resolve the repo root by walking up from CWD until we find `Cargo.toml`
/// with a `[workspace]` section.
fn find_repo_root() -> Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file() {
            let text = std::fs::read_to_string(&cargo).with_context(|| {
                format!(
                    "failed to read {} while searching for workspace root",
                    cargo.display()
                )
            })?;
            if text.contains("[workspace]") {
                return Ok(dir);
            }
        }
        let Some(parent) = dir.parent() else {
            return Err(anyhow!(
                "could not find workspace root (no Cargo.toml with [workspace] from cwd upward)"
            ));
        };
        dir = parent.to_path_buf();
    }
}

pub fn new_rule(
    cwe_id: &str,
    resource: &str,
    description: Option<&str>,
    severity: &str,
    dry_run: bool,
    force: bool,
) -> Result<()> {
    let severity = Severity::parse(severity)?;
    let repo_root = find_repo_root()?;
    let req = ScaffoldRequest {
        cwe_id: cwe_id.to_string(),
        resource: resource.to_string(),
        description: description.map(|s| s.to_string()),
        severity,
        repo_root,
        skip_catalog_check: false,
        force,
    };
    let plan = ScaffoldPlan::dry_run(&req).context("scaffold plan failed")?;

    println!(
        "Scaffold plan for {} ({} severity, resource={})",
        plan.cwe_id,
        plan.severity.as_rust(),
        plan.resource.scanner_pattern
    );
    println!("  description: {}", plan.description);
    println!();
    println!("Files to modify:");
    for edit in &plan.edits {
        println!("  + {}", edit.summary);
        println!("    {}", edit.path.display());
    }
    println!("Files to create:");
    for create in &plan.creates {
        println!("  + {}", create.path.display());
    }
    println!();

    if dry_run {
        println!("(dry-run — no files written. Re-run without --dry-run to apply.)");
        return Ok(());
    }

    plan.apply().context("apply scaffold")?;
    println!("✓ Scaffold written.");
    println!();
    println!("── Post-scaffold checklist ──");
    for (i, item) in plan.checklist.iter().enumerate() {
        println!("  {}. {}", i + 1, item);
    }
    Ok(())
}

pub fn list_rules() -> Result<()> {
    let catalog = embedded_catalog();
    let catalog_ids: BTreeSet<String> = catalog.all_ids().into_iter().cloned().collect();
    let terrain_ids: BTreeSet<String> = supported_cwes()
        .into_iter()
        .map(|s| s.to_string())
        .collect();
    let scanner_ids: BTreeSet<String> = default_rules()
        .iter()
        .map(|r| r.cwe_id.to_string())
        .collect();
    let agent_ids = crate::coverage_cmd::agent_detectable_cwes_public();
    let rows = build_rows(&catalog_ids, &terrain_ids, &scanner_ids, &agent_ids);

    println!(
        "{:<12} {:<8} {:<8} {:<8} {:<24}",
        "CWE", "Terrain", "Scanner", "Agent", "Tier"
    );
    println!("{}", "-".repeat(68));
    let mut tier_counts: std::collections::BTreeMap<&'static str, usize> =
        std::collections::BTreeMap::new();
    for row in &rows {
        let y = "  ✓";
        let n = "  ·";
        println!(
            "{:<12} {:<8} {:<8} {:<8} {:<24}",
            row.cwe_id,
            if row.terrain { y } else { n },
            if row.scanner { y } else { n },
            if row.agent { y } else { n },
            row.tier.label()
        );
        *tier_counts.entry(row.tier.label()).or_insert(0) += 1;
    }
    println!();
    println!("Summary:");
    for (label, count) in &tier_counts {
        println!("  {label:<24} {count}");
    }
    // Suggest scaffolding for catalog-only entries.
    let catalog_only: Vec<&str> = rows
        .iter()
        .filter(|r| r.tier == Tier::None)
        .map(|r| r.cwe_id.as_str())
        .take(5)
        .collect();
    if !catalog_only.is_empty() {
        println!();
        println!(
            "Next targets ({} more catalog-only CWEs). Try:",
            rows.iter().filter(|r| r.tier == Tier::None).count()
        );
        for id in catalog_only {
            println!("  powderfinger rule new {id} --resource <resource_type>");
        }
    }
    Ok(())
}
