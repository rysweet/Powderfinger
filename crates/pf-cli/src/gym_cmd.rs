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
    println!("╔══ pf-gym Detection Evaluation ══╗");
    let mut passed = 0;
    let mut total = 0;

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
        let status = if result.passed {
            passed += 1;
            "✓"
        } else {
            "✗"
        };
        println!(
            "║ D{level:2} {status} F1={:.0}% Phase={:.0}% Conn={:.0}%  {}",
            result.score.cwe_f1 * 100.0,
            result.score.phase_coverage * 100.0,
            result.score.connection_recall * 100.0,
            result.target
        );
    }

    println!("╠═══════════════════════════════╣");
    println!("║ {passed}/{total} levels passed");
    println!("╚═══════════════════════════════╝");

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
