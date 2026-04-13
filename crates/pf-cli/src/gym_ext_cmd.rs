//! CLI handlers for `powderfinger gym external`, `powderfinger gym apply`, and test scenarios.

use anyhow::Result;
use pf_gym::levels::{DetectionLevel, eval_detection_level};
use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::weakness::Weakness;

/// Load external benchmark corpus and display summary.
pub fn run_external(source: &str, repo_dir: Option<&str>) -> Result<()> {
    use pf_gym::external_corpus;

    if source == "list" {
        println!("╔══ External Benchmark Corpora ══╗");
        for cs in external_corpus::corpus_summary() {
            println!("║ {:?}", cs.source);
            println!("║   URL:    {}", cs.repo_url);
            println!("║   CWEs:   ~{}", cs.cwe_count);
            println!("║   Checks: ~{}", cs.check_count);
            println!("║   {}", cs.description);
        }
        println!("╠═══════════════════════════════╣");
        println!("║ Usage: gym external <source> --repo-dir <path>");
        println!("║ First clone the repo, then point --repo-dir at it.");
        println!("╚═══════════════════════════════╝");
        return Ok(());
    }

    let dir = repo_dir.ok_or_else(|| anyhow::anyhow!("--repo-dir required for {source}"))?;
    let path = std::path::Path::new(dir);

    let manifest = match source {
        "terragoat" => {
            external_corpus::load_terragoat_manifest(path).map_err(|e| anyhow::anyhow!(e))?
        }
        "kics" => external_corpus::load_kics_manifest(path).map_err(|e| anyhow::anyhow!(e))?,
        "checkov" => {
            external_corpus::load_checkov_manifest(path).map_err(|e| anyhow::anyhow!(e))?
        }
        _ => anyhow::bail!("Unknown source: {source}. Use: terragoat, kics, checkov, list"),
    };

    println!("╔══ External Corpus: {source} ══╗");
    println!("║ Cases loaded: {}", manifest.cases.len());
    let positives = manifest.cases.iter().filter(|c| !c.is_negative).count();
    let negatives = manifest.cases.iter().filter(|c| c.is_negative).count();
    println!("║ Positive:    {positives}");
    println!("║ Negative:    {negatives}");
    let mut cwes: Vec<_> = manifest
        .cases
        .iter()
        .map(|c| c.expected_cwe.as_str())
        .collect();
    cwes.sort();
    cwes.dedup();
    println!("║ Unique CWEs: {}", cwes.len());
    println!("╚═══════════════════════════════╝");

    Ok(())
}

/// Apply accepted improvement proposals to agent files.
pub fn run_apply(agents_dir: &str) -> Result<()> {
    use pf_gym::improve;

    let path = std::path::Path::new(agents_dir);
    if !path.exists() {
        anyhow::bail!("Agents directory not found: {agents_dir}");
    }

    let mut failed_levels = Vec::new();
    for level in 1..=10u32 {
        let dl = match level {
            1 => DetectionLevel::D1,
            2 => DetectionLevel::D2,
            3 => DetectionLevel::D3,
            4 => DetectionLevel::D4,
            5 => DetectionLevel::D5,
            6 => DetectionLevel::D6,
            7 => DetectionLevel::D7,
            8 => DetectionLevel::D8,
            9 => DetectionLevel::D9,
            10 => DetectionLevel::D10,
            _ => unreachable!(),
        };
        let result = eval_detection_level(dl);
        if !result.passed {
            failed_levels.push((level, result));
        }
    }

    if failed_levels.is_empty() {
        println!("All D1-D10 levels pass — no proposals to apply.");
        return Ok(());
    }

    let case_results: Vec<pf_gym::runner::CaseResult> = failed_levels
        .iter()
        .map(|(level, result)| pf_gym::runner::CaseResult {
            case_id: format!("D{level}"),
            expected_cwe: result.target.clone(),
            findings: vec![],
            passed: false,
            is_negative: false,
        })
        .collect();

    let patterns = improve::analyze_failures(&case_results);
    let mut proposals = improve::generate_proposals(&patterns);

    for p in &mut proposals {
        if improve::is_generalizable(p) {
            p.status = improve::ProposalStatus::Accepted;
        }
    }

    let applied = improve::apply_accepted_proposals(&mut proposals, path);
    println!("╔══ Proposal Application ══╗");
    println!("║ Total proposals:  {}", proposals.len());
    println!("║ Applied:          {applied}");
    println!(
        "║ Rejected (overfit): {}",
        proposals
            .iter()
            .filter(|p| p.status == improve::ProposalStatus::Rejected)
            .count()
    );
    println!("╚══════════════════════════╝");

    Ok(())
}

/// Build the secret-chain evaluation killchain (CWE-532 → CWE-522 → CWE-269 → CWE-94).
pub fn secret_chain() -> Killchain {
    let mut kc = Killchain::new(
        "eval-c-secret-chain",
        "CWE-532 → CWE-522 → CWE-269 → CWE-94",
    );
    let steps = [
        (
            "step-1-log-exposure",
            "CWE-532",
            KillchainPhase::InitialAccess,
            "exposed_secret",
        ),
        (
            "step-2-credential-harvest",
            "CWE-522",
            KillchainPhase::CredentialAccess,
            "stolen_cred",
        ),
        (
            "step-3-privesc",
            "CWE-269",
            KillchainPhase::PrivilegeEscalation,
            "elevated_access",
        ),
        (
            "step-4-code-exec",
            "CWE-94",
            KillchainPhase::Execution,
            "code_execution",
        ),
    ];

    for (i, (id, cwe, phase, output)) in steps.iter().enumerate() {
        kc.add_step(KillchainStep {
            id: id.to_string(),
            weakness: Weakness::new(*cwe, format!("Step {}", i + 1)).with_cwe(*cwe),
            phase: phase.clone(),
            prerequisites: if i > 0 {
                vec![steps[i - 1].0.into()]
            } else {
                vec![]
            },
            outputs: vec![output.to_string()],
            order: (i + 1) as u32,
            expected_resources: vec![],
        });

        if i > 0 {
            kc.add_connection(StepConnection {
                from_step: steps[i - 1].0.into(),
                to_step: id.to_string(),
                data_flow: steps[i - 1].3.into(),
                description: format!("{} → {}", steps[i - 1].0, id),
                alternatives: vec![],
            });
        }
    }
    kc
}
