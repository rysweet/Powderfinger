//! Scenario packs — curated CWE collections.
//!
//! Built-in packs cover well-known frameworks (OWASP Top 10, NIST 800-53,
//! CIS Azure Benchmarks). External packs are YAML files under
//! `~/.powderfinger/packs/` loaded by
//! [`crate::scenario_pack_loader::load_external_packs`] at startup.
//!
//! A pack is "deployed" by generating Terraform templates for every
//! CWE it contains into a pack-scoped output directory. CWEs that
//! have no terrain rule are skipped with a warning rather than
//! failing the whole pack.

use anyhow::{Context, Result};
use pf_terrain::rules::rule_for_cwe;
use serde::{Deserialize, Serialize};

use crate::deploy_cmd::deploy_cwe;

/// Where a pack was sourced from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackSource {
    BuiltIn,
    External,
}

/// A named collection of CWE IDs tied to a security framework or
/// threat-actor emulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioPack {
    pub name: String,
    pub version: Option<String>,
    pub description: String,
    pub author: Option<String>,
    pub cwe_ids: Vec<String>,
    pub setup_notes: Option<String>,
    pub post_deploy_checks: Vec<String>,
    pub source: PackSource,
}

/// Result of deploying a scenario pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub pack_name: String,
    pub deployed: Vec<String>,
    pub skipped: Vec<String>,
    pub total_size_bytes: u64,
}

impl ScenarioReport {
    pub fn deployed_count(&self) -> usize {
        self.deployed.len()
    }
    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }
}

fn builtin(name: &str, description: &str, cwe_ids: &[&str]) -> ScenarioPack {
    ScenarioPack {
        name: name.to_string(),
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        description: description.to_string(),
        author: Some("Powderfinger".to_string()),
        cwe_ids: cwe_ids.iter().map(|s| (*s).to_string()).collect(),
        setup_notes: None,
        post_deploy_checks: Vec::new(),
        source: PackSource::BuiltIn,
    }
}

/// Names of all built-in packs (for collision checks during install).
pub fn builtin_names() -> &'static [&'static str] {
    &["owasp-top10", "nist-800-53", "cis-benchmarks"]
}

/// Built-in + installed external packs, sorted by name.
pub fn all_packs() -> Vec<ScenarioPack> {
    let mut packs = builtin_packs();
    packs.extend(crate::scenario_pack_loader::load_external_packs());
    packs.sort_by(|a, b| a.name.cmp(&b.name));
    packs
}

/// Built-in packs only (no I/O — safe for tests).
pub fn builtin_packs() -> Vec<ScenarioPack> {
    vec![owasp_top10(), nist_800_53(), cis_benchmarks()]
}

/// OWASP Top 10 (2021 edition) — one or two representative CWEs per category.
pub fn owasp_top10() -> ScenarioPack {
    #[rustfmt::skip]
    let cwe_ids = &[
        "CWE-284", "CWE-285",
        "CWE-327", "CWE-326",
        "CWE-89", "CWE-79",
        "CWE-209",
        "CWE-16", "CWE-1004",
        "CWE-1104",
        "CWE-287", "CWE-798",
        "CWE-494",
        "CWE-532", "CWE-778",
        "CWE-918",
    ];
    builtin(
        "owasp-top10",
        "OWASP Top 10 (2021) — ten category-representative CWEs",
        cwe_ids,
    )
}

/// NIST 800-53 — common control-failure CWEs.
pub fn nist_800_53() -> ScenarioPack {
    builtin(
        "nist-800-53",
        "NIST 800-53 — top access-control and crypto failures",
        &[
            "CWE-284", "CWE-522", "CWE-319", "CWE-521", "CWE-732", "CWE-778", "CWE-798",
        ],
    )
}

/// CIS Azure Benchmarks — typical Azure misconfigurations.
pub fn cis_benchmarks() -> ScenarioPack {
    builtin(
        "cis-benchmarks",
        "CIS Azure Benchmarks — common cloud misconfigurations",
        &[
            "CWE-16", "CWE-732", "CWE-798", "CWE-1059", "CWE-306", "CWE-319", "CWE-521",
        ],
    )
}

/// Look up a pack by name, searching built-ins + external packs.
pub fn find_pack(name: &str) -> Option<ScenarioPack> {
    all_packs().into_iter().find(|p| p.name == name)
}

/// Deploy every CWE in the named pack into `<output_dir>/<pack-name>/<cwe-id>/`.
pub fn scenario(pack_name: &str, output_dir: &str) -> Result<ScenarioReport> {
    let pack = find_pack(pack_name).ok_or_else(|| {
        let mut names: Vec<String> = all_packs().into_iter().map(|p| p.name).collect();
        names.sort();
        anyhow::anyhow!(
            "Unknown pack '{pack_name}'. Available packs: {}",
            names.join(", ")
        )
    })?;

    println!("=== Scenario pack: {} ===", pack.name);
    println!("  {}", pack.description);
    println!("  CWEs: {}", pack.cwe_ids.len());

    let pack_root = format!("{output_dir}/{}", pack.name);
    std::fs::create_dir_all(&pack_root)
        .with_context(|| format!("creating pack output dir {pack_root}"))?;

    let mut deployed: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut total: u64 = 0;

    for cwe_id in &pack.cwe_ids {
        if rule_for_cwe(cwe_id).is_none() {
            tracing::warn!(
                cwe = cwe_id.as_str(),
                "no terrain rule for CWE — skipping in pack deploy"
            );
            println!("  ⚠ {cwe_id}: no terrain rule — skipped");
            skipped.push(cwe_id.clone());
            continue;
        }

        let cwe_dir = format!("{pack_root}/{}", cwe_id.to_lowercase());
        deploy_cwe(cwe_id, Some(&cwe_dir), false)
            .with_context(|| format!("deploying {cwe_id} into {cwe_dir}"))?;

        total += dir_size_bytes(std::path::Path::new(&cwe_dir));
        deployed.push(cwe_id.clone());
    }

    let report = ScenarioReport {
        pack_name: pack.name.clone(),
        deployed,
        skipped,
        total_size_bytes: total,
    };

    print_report(&report);
    Ok(report)
}

/// Print the list of available packs (built-in + external) to stdout.
pub fn list_packs() {
    let packs = all_packs();
    println!("Available scenario packs:");
    for p in &packs {
        let tag = match p.source {
            PackSource::BuiltIn => "built-in",
            PackSource::External => "external",
        };
        println!(
            "  {:<28} {:>3} CWEs  [{}]  — {}",
            p.name,
            p.cwe_ids.len(),
            tag,
            p.description
        );
    }
}

fn dir_size_bytes(dir: &std::path::Path) -> u64 {
    let mut total: u64 = 0;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += dir_size_bytes(&path);
        } else if let Ok(meta) = entry.metadata() {
            total += meta.len();
        }
    }
    total
}

fn print_report(r: &ScenarioReport) {
    println!("\n=== Pack '{}' complete ===", r.pack_name);
    println!("  Deployed: {} CWEs", r.deployed_count());
    for c in &r.deployed {
        println!("    ✓ {c}");
    }
    if !r.skipped.is_empty() {
        println!("  Skipped:  {} CWEs (no terrain rule)", r.skipped_count());
        for c in &r.skipped {
            println!("    ⚠ {c}");
        }
    }
    println!("  Total size: {} bytes", r.total_size_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_owasp_top10_pack_has_16_entries() {
        let pack = owasp_top10();
        assert_eq!(pack.name, "owasp-top10");
        assert_eq!(pack.cwe_ids.len(), 16);
        for expected in [
            "CWE-284", "CWE-327", "CWE-89", "CWE-209", "CWE-16", "CWE-1104", "CWE-287", "CWE-494",
            "CWE-532", "CWE-918",
        ] {
            assert!(
                pack.cwe_ids.iter().any(|s| s == expected),
                "missing representative CWE {expected}"
            );
        }
    }

    #[test]
    fn test_builtin_packs_nonempty() {
        let packs = builtin_packs();
        assert_eq!(packs.len(), 3);
        for p in &packs {
            assert!(!p.cwe_ids.is_empty(), "pack {} is empty", p.name);
            assert_eq!(p.source, PackSource::BuiltIn);
        }
    }

    #[test]
    fn test_find_pack() {
        assert!(find_pack("owasp-top10").is_some());
        assert!(find_pack("nist-800-53").is_some());
        assert!(find_pack("cis-benchmarks").is_some());
        assert!(find_pack("does-not-exist").is_none());
    }

    #[test]
    fn test_invalid_pack_name_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let err = scenario("bogus-pack", tmp.path().to_str().unwrap()).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("Unknown pack"));
        assert!(msg.contains("owasp-top10"));
    }

    #[test]
    fn test_scenario_deploy_generates_all_tf_files() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().to_str().unwrap();
        let report = scenario("nist-800-53", out).expect("pack deploy");
        assert_eq!(report.pack_name, "nist-800-53");
        assert_eq!(report.deployed_count() + report.skipped_count(), 7);
        assert!(report.deployed_count() > 0);
        for cwe in &report.deployed {
            let main_tf = std::path::Path::new(out)
                .join("nist-800-53")
                .join(cwe.to_lowercase())
                .join("main.tf");
            assert!(main_tf.exists(), "missing main.tf for {cwe}: {main_tf:?}");
        }
        assert!(report.total_size_bytes > 0);
    }
}
