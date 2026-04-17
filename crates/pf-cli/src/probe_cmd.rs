//! Live probe validation — run probes against deployed Azure infrastructure.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_validator::{ExecutionContext, Validator};

/// Run live validation probes against deployed infrastructure.
pub fn run_live_validation(chain_id: &str, chain_dir: &str) -> Result<()> {
    println!("=== Live validation: {chain_id} ===");

    let killchain = rebuild_killchain_for_chain(chain_id)?;
    let validator = Validator::new();
    let probes = validator.plan_probes(&killchain);
    println!(
        "  Planned {} probes for {} CWEs",
        probes.len(),
        killchain.cwe_ids().len()
    );

    let mut ctx = ExecutionContext::new(chain_dir);
    let report = validator.validate_with_context(&killchain, &mut ctx)?;

    print_report(&report);
    if report.overall_status == pf_types::validation::ValidationStatus::Fail {
        anyhow::bail!(
            "Validation failed: {}/{} probes passed",
            report.pass_count(),
            report.results.len()
        );
    }
    Ok(())
}

/// Run exploit probes (rich lifecycle) against deployed infrastructure.
pub fn run_exploit_probes(chain_id: &str, chain_dir: &str) -> Result<()> {
    println!("=== Exploit probe execution: {chain_id} ===");

    let killchain = rebuild_killchain_for_chain(chain_id)?;
    let cwe_ids = killchain.cwe_ids();
    println!("  CWEs in chain: {}", cwe_ids.join(", "));

    let probes: Vec<_> = cwe_ids
        .iter()
        .flat_map(|cwe| pf_validator::exploit_probes_for_cwe(cwe))
        .collect();
    println!("  Loaded {} exploit probes", probes.len());

    let azure_cfg = std::env::var("AZURE_CONFIG_DIR").ok();
    let mut ctx = pf_validator::ExploitContext::new(chain_dir);
    if let Some(cfg) = azure_cfg {
        ctx = ctx.with_azure_config(cfg);
    }

    let results = pf_validator::execute_exploit_probes(&probes, &mut ctx);

    let exploitable = results.iter().filter(|r| r.exploitable).count();
    let total = results.len();
    println!("\n=== Exploit Results ===");
    for r in &results {
        let icon = if r.exploitable { "💥" } else { "🛡" };
        println!("  {icon} {} — {}", r.cwe_id, r.summary);
        for ev in &r.evidence {
            println!("    Evidence: {}", truncate(ev, 120));
        }
    }
    println!(
        "\n  Exploitable: {exploitable}/{total} ({:.0}%)",
        if total > 0 {
            exploitable as f64 / total as f64 * 100.0
        } else {
            0.0
        }
    );
    Ok(())
}

/// Print a validation report to stdout.
fn print_report(report: &pf_types::validation::ValidationReport) {
    println!("\n=== Validation Report ===");
    println!("  Overall: {:?}", report.overall_status);
    println!(
        "  Pass: {} / Fail: {} / Total: {}",
        report.pass_count(),
        report.fail_count(),
        report.results.len()
    );
    println!("  Pass rate: {:.0}%", report.pass_rate() * 100.0);
    for r in &report.results {
        let icon = match r.status {
            pf_types::validation::ValidationStatus::Pass => "✓",
            pf_types::validation::ValidationStatus::Fail => "✗",
            _ => "?",
        };
        println!("  {icon} {}: {:?}", r.criterion, r.status);
        if let Some(ev) = &r.evidence {
            println!("    Evidence: {}", truncate(ev, 120));
        }
        if let Some(err) = &r.error_message {
            println!("    Error: {}", truncate(err, 120));
        }
    }
}

/// Rebuild a killchain from chain definitions for probe planning.
fn rebuild_killchain_for_chain(chain_id: &str) -> Result<pf_types::killchain::Killchain> {
    use crate::chain_defs::{nationfirst_chain_defs, ridgeline_chain_defs};

    let mut all = nationfirst_chain_defs();
    all.extend(ridgeline_chain_defs());
    let chain = all
        .iter()
        .find(|c| c.0.eq_ignore_ascii_case(chain_id))
        .ok_or_else(|| anyhow::anyhow!("Unknown chain: {chain_id}"))?;

    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let ws: Vec<_> = chain
        .2
        .iter()
        .map(|(technique, _)| {
            let cwe = crate::eval_runner::technique_to_cwe(technique);
            let plan = planner.plan_for_cwe(cwe);
            let tmpl = generator.generate(&plan);
            let mut w = pf_types::weakness::Weakness::new(chain.1, "validation").with_cwe(cwe);
            w.terraform_template = Some(tmpl);
            w.resource_plan = Some(plan);
            (w, crate::commands::cwe_to_phase(cwe))
        })
        .collect();

    Ok(composer.compose(chain.1, &format!("Validate {chain_id}"), ws)?)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        // Find a valid char boundary to avoid panicking on multibyte UTF-8
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_short() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn test_truncate_long() {
        let result = truncate(&"a".repeat(200), 50);
        assert!(result.len() < 55);
    }

    #[test]
    fn test_truncate_multibyte_utf8() {
        // "héllo" has a multibyte char at index 1-2; truncating at byte 2 would be mid-char
        let s = "héllo world, this is a longer string for testing";
        let result = truncate(s, 3);
        // Should not panic and should produce valid UTF-8
        assert!(!result.is_empty());
        assert!(result.is_ascii() || result.chars().count() > 0);
    }

    #[test]
    fn test_rebuild_known_chain() {
        let result = rebuild_killchain_for_chain("S1-EX-01");
        assert!(result.is_ok());
    }

    #[test]
    fn test_rebuild_unknown_chain() {
        let result = rebuild_killchain_for_chain("nonexistent-chain");
        assert!(result.is_err());
    }
}
