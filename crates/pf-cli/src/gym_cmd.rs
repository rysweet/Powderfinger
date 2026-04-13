//! CLI handler for `powderfinger gym` command.

use anyhow::Result;
use pf_gym::levels::{DetectionLevel, eval_detection_level};
use pf_gym::negative::{corpus_summary, generate_all_hardened_cases};
use pf_gym::runner::{DetectorType, GymConfig, GymRunner};

/// Run gym eval at a specific D-level.
pub fn run_level(level: u32) -> Result<()> {
    let dl = level_to_detection(level)?;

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

fn level_to_detection(level: u32) -> Result<DetectionLevel> {
    match level {
        1 => Ok(DetectionLevel::D1),
        2 => Ok(DetectionLevel::D2),
        3 => Ok(DetectionLevel::D3),
        4 => Ok(DetectionLevel::D4),
        5 => Ok(DetectionLevel::D5),
        6 => Ok(DetectionLevel::D6),
        7 => Ok(DetectionLevel::D7),
        8 => Ok(DetectionLevel::D8),
        9 => Ok(DetectionLevel::D9),
        10 => Ok(DetectionLevel::D10),
        11 => Ok(DetectionLevel::D11),
        12 => Ok(DetectionLevel::D12),
        13 => Ok(DetectionLevel::D13),
        14 => Ok(DetectionLevel::D14),
        15 => Ok(DetectionLevel::D15),
        _ => anyhow::bail!("Invalid detection level: {level}. Use 1-15."),
    }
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
        let dl = match level_to_detection(level) {
            Ok(dl) => dl,
            Err(_) => break,
        };
        let result = eval_detection_level(dl);
        if result.passed {
            passed += 1;
        }
        let status = if result.passed { "✓" } else { "✗" };
        // Accumulate scores for history
        aggregate_score.cwe_f1 += result.score.cwe_f1;
        aggregate_score.cwe_precision += result.score.cwe_precision;
        aggregate_score.cwe_recall += result.score.cwe_recall;
        aggregate_score.phase_coverage += result.score.phase_coverage;
        aggregate_score.connection_recall += result.score.connection_recall;
        aggregate_score.resource_accuracy += result.score.resource_accuracy;
        aggregate_score.severity_accuracy += result.score.severity_accuracy;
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
        aggregate_score.cwe_precision /= n;
        aggregate_score.cwe_recall /= n;
        aggregate_score.phase_coverage /= n;
        aggregate_score.connection_recall /= n;
        aggregate_score.resource_accuracy /= n;
        aggregate_score.severity_accuracy /= n;
        aggregate_score.false_positive_rate /= n;
    }

    println!("╠═══════════════════════════════╣");
    println!("║ {passed}/{total} levels passed");
    println!("╚═══════════════════════════════╝");

    // Save run to history for D11/D12 tracking
    let run_id = format!("run-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let record = GymRunRecord {
        id: run_id.clone(),
        eval_id: format!("D1-D{max_level}"),
        detector_version: "static-hcl-v1".into(),
        timestamp: chrono::Utc::now(),
        score: aggregate_score,
        case_count: total as usize,
        positive_count: passed as usize,
        negative_count: (total - passed) as usize,
    };

    // Save to SQLite (primary)
    let db_path = std::path::Path::new(".pf-gym-history.db");
    match pf_gym::SqliteHistory::open(db_path) {
        Ok(store) => {
            if let Err(e) = store.insert(&record) {
                eprintln!("Warning: could not save to SQLite history: {e}");
            } else {
                println!("History saved to .pf-gym-history.db (run: {run_id})");
            }
        }
        Err(e) => eprintln!("Warning: could not open SQLite history: {e}"),
    }

    // Save to JSON history (backward compat)
    let history_path = ".pf-gym-history.json";
    let mut history = match RunHistory::load(history_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Warning: could not load gym history ({history_path}): {e} — starting fresh");
            RunHistory::default()
        }
    };
    history.add(record);
    if let Err(e) = history.save(history_path) {
        eprintln!("Warning: could not save JSON history: {e}");
    }

    Ok(())
}

/// Run gym against the eval-c secret chain scenario.
pub fn run_secret_chain() -> Result<()> {
    let kc = crate::gym_ext_cmd::secret_chain();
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
                let json = match std::fs::read_to_string(&path) {
                    Ok(s) if s.is_empty() => {
                        println!("║ {name}: skipped (file is empty: {path})");
                        continue;
                    }
                    Ok(s) => s,
                    Err(e) => {
                        println!("║ {name}: skipped (cannot read {path}: {e})");
                        continue;
                    }
                };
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
    use pf_gym::reviewer::OverfittingReviewer;

    println!("╔══ pf-gym Self-Improvement Analysis ══╗");

    // Collect failures from D1-D15
    let mut failed_levels = Vec::new();
    for level in 1..=15u32 {
        let dl = match level_to_detection(level) {
            Ok(dl) => dl,
            Err(_) => break,
        };
        let result = eval_detection_level(dl);
        if !result.passed {
            failed_levels.push((level, result));
        }
    }

    if failed_levels.is_empty() {
        println!("║ All D1-D15 levels pass — no failures to analyze.");
        println!("╚══════════════════════════════════════╝");
        return Ok(());
    }

    println!("║ Failed levels: {}", failed_levels.len());
    for (level, result) in &failed_levels {
        println!("║   D{level}: {}", result.actual);
    }

    // Build case results for failure analysis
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

    // Use OverfittingReviewer for structured review
    let reviewer = OverfittingReviewer::new();
    let (proposals, reviews, summary) = reviewer.review_from_failures(&case_results);

    println!("╠══ Failure Patterns ═══════════════════╣");
    let patterns = improve::analyze_failures(&case_results);
    for p in &patterns {
        println!(
            "║ {:?}: {} occurrence(s) — CWEs: {}",
            p.category,
            p.count,
            p.cwe_ids.join(", ")
        );
    }

    println!("╠══ Overfitting Review ═════════════════╣");
    println!("║ Total proposals: {}", summary.total);
    println!("║ Approved:        {}", summary.approved);
    println!("║ Rejected:        {}", summary.rejected);
    println!("║ Needs review:    {}", summary.needs_review);

    println!("╠══ Proposal Details ═══════════════════╣");
    for (prop, review) in proposals.iter().zip(reviews.iter()) {
        let verdict = match review.verdict {
            pf_gym::ReviewVerdict::Approve => "✓ APPROVED",
            pf_gym::ReviewVerdict::Reject => "✗ REJECTED",
            pf_gym::ReviewVerdict::NeedsReview => "? NEEDS REVIEW",
        };
        println!("║ Agent: {} [{verdict}]", prop.agent_name);
        println!("║   Score: {:.2}", review.generalizability_score);
        println!("║   {}", prop.suggested_change);
        for reason in &review.reasons {
            println!("║     · {reason}");
        }
    }
    println!("╚══════════════════════════════════════╝");

    Ok(())
}

/// Load external benchmark corpus and display summary.
pub fn run_external(source: &str, repo_dir: Option<&str>) -> Result<()> {
    crate::gym_ext_cmd::run_external(source, repo_dir)
}

/// Apply accepted improvement proposals to agent files.
pub fn run_apply(agents_dir: &str) -> Result<()> {
    crate::gym_ext_cmd::run_apply(agents_dir)
}
