//! Pre-built scenario packs — curated CWE collections mapped to
//! well-known security frameworks (OWASP Top 10, NIST 800-53,
//! CIS Azure Benchmarks).
//!
//! A pack is deployed by generating Terraform templates for every
//! CWE it contains into a pack-scoped output directory. CWEs that
//! have no terrain rule are skipped with a warning rather than
//! failing the whole pack.

use anyhow::{Context, Result};
use pf_terrain::rules::rule_for_cwe;

use crate::deploy_cmd::deploy_cwe;

/// A named collection of CWE IDs tied to a security framework.
#[derive(Debug, Clone)]
pub struct ScenarioPack {
    pub name: &'static str,
    pub description: &'static str,
    pub cwe_ids: Vec<&'static str>,
}

/// Result of deploying a scenario pack.
#[derive(Debug, Clone)]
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

/// All built-in packs.
pub fn all_packs() -> Vec<ScenarioPack> {
    vec![owasp_top10(), nist_800_53(), cis_benchmarks()]
}

/// OWASP Top 10 (2021 edition) — one or two representative CWEs per category.
pub fn owasp_top10() -> ScenarioPack {
    #[rustfmt::skip]
    let cwe_ids = vec![
        // A01 Broken Access Control
        "CWE-284", "CWE-285",
        // A02 Cryptographic Failures
        "CWE-327", "CWE-326",
        // A03 Injection
        "CWE-89", "CWE-79",
        // A04 Insecure Design
        "CWE-209",
        // A05 Security Misconfiguration
        "CWE-16", "CWE-1004",
        // A06 Vulnerable & Outdated Components
        "CWE-1104",
        // A07 Identification & Authentication Failures
        "CWE-287", "CWE-798",
        // A08 Software & Data Integrity Failures
        "CWE-494",
        // A09 Security Logging & Monitoring Failures
        "CWE-532", "CWE-778",
        // A10 Server-Side Request Forgery
        "CWE-918",
    ];
    ScenarioPack {
        name: "owasp-top10",
        description: "OWASP Top 10 (2021) — ten category-representative CWEs",
        cwe_ids,
    }
}

/// NIST 800-53 — common control-failure CWEs.
pub fn nist_800_53() -> ScenarioPack {
    ScenarioPack {
        name: "nist-800-53",
        description: "NIST 800-53 — top access-control and crypto failures",
        cwe_ids: vec![
            "CWE-284", "CWE-522", "CWE-319", "CWE-521", "CWE-732", "CWE-778", "CWE-798",
        ],
    }
}

/// CIS Azure Benchmarks — typical Azure misconfigurations.
pub fn cis_benchmarks() -> ScenarioPack {
    ScenarioPack {
        name: "cis-benchmarks",
        description: "CIS Azure Benchmarks — common cloud misconfigurations",
        cwe_ids: vec![
            "CWE-16", "CWE-732", "CWE-798", "CWE-1059", "CWE-306", "CWE-319", "CWE-521",
        ],
    }
}

/// Look up a pack by name.
pub fn find_pack(name: &str) -> Option<ScenarioPack> {
    all_packs().into_iter().find(|p| p.name == name)
}

/// Deploy every CWE in the named pack into `<output_dir>/<pack-name>/<cwe-id>/`.
///
/// CWEs without a terrain rule are logged and skipped rather than failing
/// the whole pack.
pub fn scenario(pack_name: &str, output_dir: &str) -> Result<ScenarioReport> {
    let pack = find_pack(pack_name).ok_or_else(|| {
        let mut names: Vec<&'static str> = all_packs().iter().map(|p| p.name).collect();
        names.sort_by_key(|n| *n);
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
                cwe = cwe_id,
                "no terrain rule for CWE — skipping in pack deploy"
            );
            println!("  ⚠ {cwe_id}: no terrain rule — skipped");
            skipped.push((*cwe_id).to_string());
            continue;
        }

        let cwe_dir = format!("{pack_root}/{}", cwe_id.to_lowercase());
        deploy_cwe(cwe_id, Some(&cwe_dir), false)
            .with_context(|| format!("deploying {cwe_id} into {cwe_dir}"))?;

        total += dir_size_bytes(std::path::Path::new(&cwe_dir));
        deployed.push((*cwe_id).to_string());
    }

    let report = ScenarioReport {
        pack_name: pack.name.to_string(),
        deployed,
        skipped,
        total_size_bytes: total,
    };

    print_report(&report);
    Ok(report)
}

/// Print the list of available packs to stdout.
pub fn list_packs() {
    let mut packs = all_packs();
    packs.sort_by_key(|p| p.name);
    println!("Available scenario packs:");
    for p in &packs {
        println!(
            "  {:<16} {:>3} CWEs  — {}",
            p.name,
            p.cwe_ids.len(),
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
    fn test_owasp_top10_pack_has_10_entries() {
        // 10 OWASP categories, but some have 2 representative CWEs — we
        // assert the total CWE count matches the hardcoded list length
        // and that every category is represented.
        let pack = owasp_top10();
        assert_eq!(pack.name, "owasp-top10");
        assert_eq!(pack.cwe_ids.len(), 16);
        for expected in [
            "CWE-284", "CWE-327", "CWE-89", "CWE-209", "CWE-16", "CWE-1104", "CWE-287", "CWE-494",
            "CWE-532", "CWE-918",
        ] {
            assert!(
                pack.cwe_ids.contains(&expected),
                "missing representative CWE {expected}"
            );
        }
    }

    #[test]
    fn test_all_packs_nonempty() {
        let packs = all_packs();
        assert_eq!(packs.len(), 3);
        for p in &packs {
            assert!(!p.cwe_ids.is_empty(), "pack {} is empty", p.name);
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
        // Use nist-800-53 pack — smaller (7 CWEs) so the test is fast.
        let report = scenario("nist-800-53", out).expect("pack deploy");
        assert_eq!(report.pack_name, "nist-800-53");
        assert_eq!(
            report.deployed_count() + report.skipped_count(),
            7,
            "expected 7 CWEs total, got deployed={} skipped={}",
            report.deployed_count(),
            report.skipped_count()
        );
        assert!(
            report.deployed_count() > 0,
            "expected at least one deployed CWE"
        );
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
