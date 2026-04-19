//! `powderfinger investigate chains` — correlate findings into killchains.

use anyhow::{Context, Result, anyhow};
use pf_agent::context::Finding;
use pf_investigate::chain_detector::{ChainMatch, builtin_signatures, detect_chains};
use std::path::Path;

pub fn chains(run_dir: &str, format: &str) -> Result<()> {
    let dir = Path::new(run_dir);
    if !dir.is_dir() {
        return Err(anyhow!("run-dir '{run_dir}' is not a directory"));
    }
    let findings = load_findings(dir)?;
    let matches = detect_chains(&findings, &builtin_signatures());

    match format.to_lowercase().as_str() {
        "json" => {
            let v = serde_json::json!({
                "run_dir": run_dir,
                "findings_count": findings.len(),
                "chains": matches,
            });
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        "table" | "" => print_table(&findings, &matches),
        other => return Err(anyhow!("unknown format '{other}' (use 'table' or 'json')")),
    }
    Ok(())
}

fn print_table(findings: &[Finding], matches: &[ChainMatch]) {
    println!("Detected Killchains");
    println!("  Findings analyzed: {}", findings.len());
    println!("  Signatures matched: {}", matches.len());
    println!();
    if matches.is_empty() {
        println!("  (no killchains detected)");
        return;
    }
    println!(
        "  {:<40} {:>6}  {:<8}  STEPS",
        "SIGNATURE", "MATCH%", "STATUS"
    );
    println!("  {}", "-".repeat(78));
    for m in matches {
        let pct = (m.completeness * 100.0).round() as i64;
        let status = if m.full { "FULL" } else { "PARTIAL" };
        let steps = m.matched_cwes.join(" → ");
        println!(
            "  {:<40} {:>5}%  {:<8}  {}",
            truncate(&m.signature_name, 40),
            pct,
            status,
            steps
        );
        if !m.matched_finding_ids.is_empty() {
            println!("      findings: {}", m.matched_finding_ids.join(" → "));
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Load findings from a run directory.
///
/// Prefers `findings.json` (a bare array of `Finding`), otherwise falls back
/// to `investigation-report.json` and extracts the `findings` array.
pub fn load_findings(run_dir: &Path) -> Result<Vec<Finding>> {
    let direct = run_dir.join("findings.json");
    if direct.exists() {
        let bytes =
            std::fs::read(&direct).with_context(|| format!("reading {}", direct.display()))?;
        return serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", direct.display()));
    }
    let report = run_dir.join("investigation-report.json");
    if report.exists() {
        let bytes =
            std::fs::read(&report).with_context(|| format!("reading {}", report.display()))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", report.display()))?;
        if let Some(arr) = value.get("findings") {
            return serde_json::from_value::<Vec<Finding>>(arr.clone())
                .context("findings[] field in investigation-report.json");
        }
    }
    Err(anyhow!(
        "no findings.json or investigation-report.json in {}",
        run_dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_types::weakness::Severity;
    use tempfile::TempDir;

    fn f(id: &str, cwe: &str) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: cwe.into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::High,
            resource_id: "/r/1".into(),
            resource_type: "azurerm_x".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "t".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn loads_from_findings_json() {
        let dir = TempDir::new().unwrap();
        let findings = vec![f("1", "CWE-287"), f("2", "CWE-639"), f("3", "CWE-200")];
        std::fs::write(
            dir.path().join("findings.json"),
            serde_json::to_string(&findings).unwrap(),
        )
        .unwrap();
        let loaded = load_findings(dir.path()).unwrap();
        assert_eq!(loaded.len(), 3);
    }

    #[test]
    fn chains_table_runs_without_error() {
        let dir = TempDir::new().unwrap();
        let findings = vec![f("1", "CWE-918"), f("2", "CWE-522"), f("3", "CWE-284")];
        std::fs::write(
            dir.path().join("findings.json"),
            serde_json::to_string(&findings).unwrap(),
        )
        .unwrap();
        chains(dir.path().to_str().unwrap(), "table").unwrap();
        chains(dir.path().to_str().unwrap(), "json").unwrap();
    }

    #[test]
    fn errors_on_missing_dir() {
        let dir = TempDir::new().unwrap();
        let err = chains(dir.path().to_str().unwrap(), "table").unwrap_err();
        assert!(err.to_string().contains("no findings"));
    }
}
