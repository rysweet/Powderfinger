//! CWE coverage report — shows catalog, terrain, scanner, and agent coverage.

use anyhow::Result;
use pf_cwe::embedded_catalog;
use pf_investigate::scanner_rules::default_rules;
use pf_terrain::rules::supported_cwes;
use std::collections::BTreeSet;

pub fn run(format: &str) -> Result<()> {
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

    let agent_ids = agent_detectable_cwes();

    match format {
        "json" => print_json(&catalog_ids, &terrain_ids, &scanner_ids, &agent_ids),
        _ => print_table(&catalog_ids, &terrain_ids, &scanner_ids, &agent_ids),
    }
}

fn print_table(
    catalog: &BTreeSet<String>,
    terrain: &BTreeSet<String>,
    scanner: &BTreeSet<String>,
    agent: &BTreeSet<String>,
) -> Result<()> {
    let all: BTreeSet<&String> = catalog
        .iter()
        .chain(terrain.iter())
        .chain(scanner.iter())
        .chain(agent.iter())
        .collect();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                  Powderfinger CWE Coverage                  ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!(
        "║ Catalog: {:>3}  Terrain: {:>3}  Scanner: {:>3}  Agent: {:>3}     ║",
        catalog.len(),
        terrain.len(),
        scanner.len(),
        agent.len()
    );
    println!("╠═══════════╦═════════╦═════════╦═════════╦══════════════════╣");
    println!("║ CWE ID    ║ Catalog ║ Terrain ║ Scanner ║ Agent-Detectable ║");
    println!("╠═══════════╬═════════╬═════════╬═════════╬══════════════════╣");

    for id in &all {
        let c = if catalog.contains(*id) {
            "  ✓  "
        } else {
            "  ·  "
        };
        let t = if terrain.contains(*id) {
            "  ✓  "
        } else {
            "  ·  "
        };
        let s = if scanner.contains(*id) {
            "  ✓  "
        } else {
            "  ·  "
        };
        let a = if agent.contains(*id) {
            "  ✓  "
        } else {
            "  ·  "
        };
        println!("║ {:<9} ║  {c}  ║  {t}  ║  {s}  ║       {a}        ║", id);
    }

    println!("╚═══════════╩═════════╩═════════╩═════════╩══════════════════╝");

    let both = terrain.intersection(scanner).count();
    let terrain_only: Vec<_> = terrain.difference(scanner).collect();
    let scanner_only: Vec<_> = scanner.difference(terrain).collect();

    println!();
    println!("Coverage depth:");
    println!(
        "  Terrain + Scanner: {both} CWEs have both template generation and runtime detection"
    );
    if !terrain_only.is_empty() {
        println!(
            "  Terrain only:      {} CWEs can generate templates but lack scanner rules",
            terrain_only.len()
        );
    }
    if !scanner_only.is_empty() {
        println!(
            "  Scanner only:      {} CWEs have scanner rules but no terrain templates",
            scanner_only.len()
        );
    }

    let catalog_nocoverage: Vec<_> = catalog
        .iter()
        .filter(|id| !terrain.contains(*id) && !scanner.contains(*id))
        .collect();
    if !catalog_nocoverage.is_empty() {
        println!(
            "  Catalog only:      {} CWEs documented but not yet actionable",
            catalog_nocoverage.len()
        );
    }

    Ok(())
}

fn print_json(
    catalog: &BTreeSet<String>,
    terrain: &BTreeSet<String>,
    scanner: &BTreeSet<String>,
    agent: &BTreeSet<String>,
) -> Result<()> {
    let all: BTreeSet<&String> = catalog
        .iter()
        .chain(terrain.iter())
        .chain(scanner.iter())
        .chain(agent.iter())
        .collect();

    let entries: Vec<serde_json::Value> = all
        .iter()
        .map(|id| {
            serde_json::json!({
                "cwe_id": id,
                "catalog": catalog.contains(*id),
                "terrain": terrain.contains(*id),
                "scanner": scanner.contains(*id),
                "agent_detectable": agent.contains(*id),
            })
        })
        .collect();

    let report = serde_json::json!({
        "summary": {
            "catalog_count": catalog.len(),
            "terrain_count": terrain.len(),
            "scanner_count": scanner.len(),
            "agent_count": agent.len(),
            "total_unique": all.len(),
        },
        "coverage": entries,
    });

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// CWEs detectable by investigation agents via Azure CLI/Resource Graph queries.
/// These go beyond static scanner rules — agents can reason about runtime config.
fn agent_detectable_cwes() -> BTreeSet<String> {
    agent_detectable_cwes_public()
}

/// Publicly accessible copy — used by the `rule list` command to avoid
/// duplicating the list.
pub fn agent_detectable_cwes_public() -> BTreeSet<String> {
    [
        "CWE-200", "CWE-250", "CWE-276", "CWE-284", "CWE-295", "CWE-306", "CWE-311", "CWE-312",
        "CWE-319", "CWE-326", "CWE-327", "CWE-400", "CWE-489", "CWE-522", "CWE-693", "CWE-732",
        "CWE-798", "CWE-862", "CWE-863", "CWE-918", "CWE-922", "CWE-1004", "CWE-1188",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_coverage_runs() {
        let catalog = embedded_catalog();
        assert!(catalog.len() > 200);

        let terrain = supported_cwes();
        assert!(terrain.len() > 15);

        let scanner = default_rules();
        assert!(scanner.len() > 30);
    }

    #[test]
    fn test_agent_cwes_in_catalog() {
        let catalog = embedded_catalog();
        let agent = agent_detectable_cwes();
        for id in &agent {
            assert!(
                catalog.get(id).is_some(),
                "Agent-detectable {id} not in catalog"
            );
        }
    }

    #[test]
    fn test_json_output() {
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
        let agent_ids = agent_detectable_cwes();
        let result = print_json(&catalog_ids, &terrain_ids, &scanner_ids, &agent_ids);
        assert!(result.is_ok());
    }
}
