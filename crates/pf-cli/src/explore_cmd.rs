//! Interactive CWE browser (`powderfinger explore`).

use anyhow::{Context, Result};
use dialoguer::{Input, Select, theme::ColorfulTheme};
use pf_cwe::{CweCatalog, CweEntry, embedded_catalog};
use pf_terrain::planner::TerrainPlanner;
use std::collections::HashSet;

use crate::deploy_cmd;
use crate::explore_data::{
    MenuSelection, TOP_LEVEL_MENU, classify_menu, cwes_for_keyword, format_entry_label,
    owasp_top_10_entries,
};

/// Entry point for the `explore` subcommand.
pub fn explore() -> Result<()> {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let supported: HashSet<&'static str> = planner.supported_cwes().into_iter().collect();

    println!("=== Powderfinger Interactive Explorer ===");
    println!(
        "{} CWEs loaded, {} with terrain rules",
        catalog.len(),
        supported.len()
    );

    loop {
        let idx = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Select a category")
            .items(TOP_LEVEL_MENU)
            .default(0)
            .interact()?;

        let Some(selection) = classify_menu(TOP_LEVEL_MENU[idx]) else {
            continue;
        };
        match selection {
            MenuSelection::Exit => {
                println!("Goodbye.");
                return Ok(());
            }
            MenuSelection::OwaspTop10 => {
                let entries = owasp_top_10_entries(catalog);
                browse_entries(&supported, &entries)?;
            }
            MenuSelection::CategoryKeyword(kw) => {
                let entries = cwes_for_keyword(catalog, kw);
                if entries.is_empty() {
                    println!("No CWEs matched '{kw}'.");
                    continue;
                }
                browse_entries(&supported, &entries)?;
            }
            MenuSelection::BrowseByNumber => {
                if let Some(entry) = prompt_for_cwe(catalog)? {
                    cwe_detail_loop(&supported, entry)?;
                }
            }
        }
    }
}

fn browse_entries(supported: &HashSet<&'static str>, entries: &[&CweEntry]) -> Result<()> {
    if entries.is_empty() {
        println!("No CWEs in this category.");
        return Ok(());
    }

    let mut labels: Vec<String> = entries
        .iter()
        .map(|e| format_entry_label(e, has_rule(supported, &e.id)))
        .collect();
    labels.push("← Back".to_string());

    let idx = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Pick a CWE")
        .items(&labels)
        .default(0)
        .interact()?;

    if idx == labels.len() - 1 {
        return Ok(());
    }
    cwe_detail_loop(supported, entries[idx])
}

fn cwe_detail_loop(supported: &HashSet<&'static str>, entry: &CweEntry) -> Result<()> {
    loop {
        println!("\n╔══ {} ══╗", entry.id);
        println!("║ Name: {}", entry.name);
        println!("║ Severity: {}", entry.severity.as_deref().unwrap_or("N/A"));
        if let Some(cat) = &entry.category {
            println!("║ Category: {cat}");
        }
        println!("║ Description:");
        for line in wrap_plain(&entry.description, 72) {
            println!("║   {line}");
        }
        let has = has_rule(supported, &entry.id);
        println!(
            "║ Terrain rule: {}",
            if has { "yes" } else { "no (cannot deploy)" }
        );
        println!("╚════════════════════╝");

        let actions: Vec<&str> = if has {
            vec!["Deploy", "View terrain plan", "Back"]
        } else {
            vec!["View terrain plan", "Back"]
        };
        let idx = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Action")
            .items(&actions)
            .default(0)
            .interact()?;

        match actions[idx] {
            "Deploy" => run_deploy(&entry.id)?,
            "View terrain plan" => show_terrain_plan(&entry.id),
            _ => return Ok(()),
        }
    }
}

fn run_deploy(cwe_id: &str) -> Result<()> {
    let default_dir = format!("./output/{cwe_id}");
    let output_dir: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("Output directory")
        .default(default_dir)
        .interact_text()?;

    deploy_cmd::deploy(&[cwe_id.to_string()], &output_dir, false, None, false)
        .with_context(|| format!("deploy failed for {cwe_id}"))?;
    Ok(())
}

fn show_terrain_plan(cwe_id: &str) {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe(cwe_id);
    println!(
        "\nTerrain plan for {cwe_id}: {} resources",
        plan.resources.len()
    );
    for r in &plan.resources {
        println!("  - {:?}: {}", r.resource_type, r.name);
    }
    if !plan.notes.is_empty() {
        println!("Notes:");
        for n in &plan.notes {
            println!("  • {n}");
        }
    }
}

fn prompt_for_cwe(catalog: &CweCatalog) -> Result<Option<&CweEntry>> {
    let raw: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter CWE id (e.g. 79 or CWE-79, blank to cancel)")
        .allow_empty(true)
        .interact_text()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let id = if trimmed.to_uppercase().starts_with("CWE-") {
        trimmed.to_uppercase()
    } else {
        format!("CWE-{trimmed}")
    };
    match catalog.get(&id) {
        Some(entry) => Ok(Some(entry)),
        None => {
            println!("No catalog entry for {id}");
            Ok(None)
        }
    }
}

fn has_rule(supported: &HashSet<&'static str>, cwe_id: &str) -> bool {
    supported.contains(cwe_id)
}

fn wrap_plain(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.len() + 1 + word.len() <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_rule_uses_set() {
        let mut set: HashSet<&'static str> = HashSet::new();
        set.insert("CWE-532");
        assert!(has_rule(&set, "CWE-532"));
        assert!(!has_rule(&set, "CWE-9999"));
    }

    #[test]
    fn wrap_plain_respects_width() {
        let wrapped = wrap_plain("one two three four five six", 10);
        for line in &wrapped {
            assert!(line.len() <= 10, "line too long: {line:?}");
        }
        assert_eq!(wrapped.join(" "), "one two three four five six");
    }
}
