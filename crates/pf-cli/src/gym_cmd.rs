//! CLI handler for `powderfinger gym` command.

use anyhow::Result;
use pf_gym::levels::{DetectionLevel, eval_detection_level};
use pf_gym::negative::{corpus_summary, generate_all_hardened_cases};
use pf_gym::runner::{DetectorType, GymConfig, GymRunner};
use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::weakness::Weakness;

/// Run gym eval at a specific D-level.
pub fn run_level(level: u32) -> Result<()> {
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
        11 => DetectionLevel::D11,
        12 => DetectionLevel::D12,
        _ => anyhow::bail!("Invalid detection level: {level}. Use 1-12."),
    };

    let result = eval_detection_level(dl);
    let status = if result.passed {
        "✓ PASS"
    } else {
        "✗ FAIL"
    };

    println!("╔══ Detection Level D{level} ══╗");
    println!("║ {status}");
    println!("║ Target:  {}", result.target);
    println!("║ Actual:  {}", result.actual);
    println!("║ F1:      {:.1}%", result.score.cwe_f1 * 100.0);
    println!("║ Phase:   {:.1}%", result.score.phase_coverage * 100.0);
    println!("║ Conn:    {:.1}%", result.score.connection_recall * 100.0);
    println!("╚═══════════════════════╝");

    Ok(())
}

/// Run all D-levels up to the specified max.
pub fn run_all_levels(max_level: u32) -> Result<()> {
    use pf_gym::history::{GymRunRecord, RunHistory};
    use pf_gym::scorer::GymScore;

    println!("╔══ pf-gym Detection Evaluation ══╗");
    let mut passed = 0;
    let mut total = 0;
    let mut aggregate_score = GymScore {
        cwe_precision: 0.0,
        cwe_recall: 0.0,
        cwe_f1: 0.0,
        phase_coverage: 0.0,
        connection_recall: 0.0,
        resource_accuracy: 0.0,
        severity_accuracy: 0.0,
        false_positive_rate: 0.0,
        per_cwe: std::collections::HashMap::new(),
        per_phase: std::collections::HashMap::new(),
    };

    for level in 1..=max_level {
        total += 1;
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
            11 => DetectionLevel::D11,
            12 => DetectionLevel::D12,
            _ => break,
        };
        let result = eval_detection_level(dl);
        if result.passed {
            passed += 1;
        }
        let status = if result.passed { "✓" } else { "✗" };
        // Accumulate scores for history
        aggregate_score.cwe_f1 += result.score.cwe_f1;
        aggregate_score.phase_coverage += result.score.phase_coverage;
        aggregate_score.connection_recall += result.score.connection_recall;
        aggregate_score.false_positive_rate += result.score.false_positive_rate;

        println!(
            "║ D{level:2} {status} F1={:.0}% Phase={:.0}% Conn={:.0}%  {}",
            result.score.cwe_f1 * 100.0,
            result.score.phase_coverage * 100.0,
            result.score.connection_recall * 100.0,
            result.target
        );
    }

    // Average the aggregate score
    if total > 0 {
        let n = total as f64;
        aggregate_score.cwe_f1 /= n;
        aggregate_score.phase_coverage /= n;
        aggregate_score.connection_recall /= n;
        aggregate_score.false_positive_rate /= n;
    }

    println!("╠═══════════════════════════════╣");
    println!("║ {passed}/{total} levels passed");
    println!("╚═══════════════════════════════╝");

    // Save run to history for D11/D12 tracking
    let history_path = ".pf-gym-history.json";
    let mut history = RunHistory::load(history_path).unwrap_or_default();
    let run_id = format!("run-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    history.add(GymRunRecord {
        id: run_id,
        eval_id: format!("D1-D{max_level}"),
        detector_version: "static-hcl-v1".into(),
        timestamp: chrono::Utc::now(),
        score: aggregate_score,
        case_count: total as usize,
        positive_count: passed as usize,
        negative_count: (total - passed) as usize,
    });
    if let Err(e) = history.save(history_path) {
        eprintln!("Warning: could not save gym history: {e}");
    }

    Ok(())
}

/// Run gym against the eval-c secret chain scenario.
pub fn run_secret_chain() -> Result<()> {
    let kc = secret_chain();
    let runner = GymRunner::new(GymConfig {
        suite_name: "eval-c-secret-chain".into(),
        include_negatives: true,
        detector: DetectorType::StaticHcl,
    });
    let result = runner.run(&kc);

    println!("╔══ Secret Chain Gym Run ══╗");
    println!("║ Cases:     {}", result.total_cases);
    println!("║ Positive:  {}", result.positive_cases);
    println!("║ Negative:  {}", result.negative_cases);
    println!("╠════════ Scores ════════╣");
    println!("║ CWE F1:    {:.1}%", result.score.cwe_f1 * 100.0);
    println!("║ Phase:     {:.1}%", result.score.phase_coverage * 100.0);
    println!(
        "║ Conn:      {:.1}%",
        result.score.connection_recall * 100.0
    );
    println!(
        "║ FP Rate:   {:.1}%",
        result.score.false_positive_rate * 100.0
    );
    println!("╠════ Per-Case Results ══╣");
    for cr in &result.per_case_results {
        let status = if cr.passed { "✓" } else { "✗" };
        let kind = if cr.is_negative { "NEG" } else { "POS" };
        println!("║ {status} [{kind}] {} — {}", cr.case_id, cr.expected_cwe);
    }
    println!("╚════════════════════════╝");

    Ok(())
}

/// Show negative corpus stats.
pub fn show_negative_corpus() -> Result<()> {
    let cases = generate_all_hardened_cases();
    let summary = corpus_summary(&cases);

    println!("╔══ Negative Corpus ══╗");
    println!("║ CWEs attempted:  {}", summary.total_cwes_attempted);
    println!("║ Cases generated: {}", summary.total_cases_generated);
    println!("║ Remediations:    {}", summary.total_remediations);
    println!("╚═════════════════════╝");

    Ok(())
}

/// Run a benchmark suite and display results.
pub fn run_benchmark(suite: &str) -> Result<()> {
    use pf_gym::benchmark;

    println!("╔══ pf-gym Benchmark ══╗");
    let suites: Vec<&str> = match suite {
        "all" => vec!["catalog", "nationfirst", "ridgeline", "secret-chain"],
        s => vec![s],
    };

    for name in &suites {
        let manifest = match *name {
            "catalog" => benchmark::catalog_snapshot_manifest(),
            "secret-chain" => benchmark::secret_chain_manifest(),
            "nationfirst" | "ridgeline" => {
                let path = format!(
                    "data/eval/eval-{}-{name}.json",
                    if *name == "nationfirst" { "a" } else { "b" }
                );
                let json = std::fs::read_to_string(&path).unwrap_or_default();
                if json.is_empty() {
                    println!("║ {name}: skipped (file not found: {path})");
                    continue;
                }
                benchmark::load_msec_manifest(&json).map_err(|e| anyhow::anyhow!(e))?
            }
            _ => anyhow::bail!(
                "Unknown suite: {name}. Use: catalog, nationfirst, ridgeline, secret-chain, all"
            ),
        };
        println!("║ Suite: {name}");
        println!("║   Cases: {}", manifest.cases.len());
        println!("║   CWEs:  {}", {
            let mut cwes: Vec<_> = manifest
                .cases
                .iter()
                .map(|c| c.expected_cwe.as_str())
                .collect();
            cwes.sort();
            cwes.dedup();
            cwes.len()
        });
    }
    println!("╚═══════════════════════╝");
    Ok(())
}

/// Analyze gym failures and generate improvement proposals.
pub fn run_improve() -> Result<()> {
    use pf_gym::improve;
    use pf_gym::levels::{DetectionLevel, eval_detection_level};

    println!("╔══ pf-gym Self-Improvement Analysis ══╗");

    // Collect failures from D1-D10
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
        println!("║ All D1-D10 levels pass — no failures to analyze.");
        println!("╚══════════════════════════════════════╝");
        return Ok(());
    }

    println!("║ Failed levels: {}", failed_levels.len());
    for (level, result) in &failed_levels {
        println!("║   D{level}: {}", result.actual);
    }

    // Build mock case results for failure analysis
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
    let proposals = improve::generate_proposals(&patterns);

    println!("╠══ Failure Patterns ═══════════════════╣");
    for p in &patterns {
        println!(
            "║ {:?}: {} occurrence(s) — CWEs: {}",
            p.category,
            p.count,
            p.cwe_ids.join(", ")
        );
    }

    println!("╠══ Improvement Proposals ══════════════╣");
    for prop in &proposals {
        println!("║ Agent: {}", prop.agent_name);
        println!("║   {}", prop.suggested_change);
    }
    println!("╚══════════════════════════════════════╝");

    Ok(())
}

fn secret_chain() -> Killchain {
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

/// Load external benchmark corpus and display summary.
pub fn run_external(source: &str, repo_dir: Option<&str>) -> Result<()> {
    crate::gym_ext_cmd::run_external(source, repo_dir)
}

/// Apply accepted improvement proposals to agent files.
pub fn run_apply(agents_dir: &str) -> Result<()> {
    crate::gym_ext_cmd::run_apply(agents_dir)
}
