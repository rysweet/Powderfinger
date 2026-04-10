//! CLI handlers for the `improve` subcommand (gym-climbing self-improvement).

use anyhow::Result;
use pf_improve::climber::ClimbHistory;
use pf_improve::{ClimbConfig, CycleVerdict};

/// Run a single improvement cycle.
pub fn run_cycle(target_level: u32, agents_dir: &str) -> Result<()> {
    let config = ClimbConfig {
        target_d_level: target_level,
        agents_dir: agents_dir.into(),
        ..ClimbConfig::default()
    };

    println!("╔══ Improvement Cycle ══╗");
    println!("║ Target D-level: D{target_level}");
    println!("║ Agents dir:     {agents_dir}");
    println!("╚═══════════════════════╝\n");

    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(pf_improve::climber::run_cycle(&config, 1));

    println!("=== Cycle Result ===");
    println!("  Before score:  {:.1}%", result.before_score * 100.0);
    println!("  After score:   {:.1}%", result.after_score * 100.0);
    println!(
        "  Delta:         {:+.1}%",
        (result.after_score - result.before_score) * 100.0
    );
    println!(
        "  Proposals:     {} generated, {} applied",
        result.proposals_generated, result.proposals_applied
    );
    println!("  Verdict:       {:?}", result.verdict);
    println!("  Duration:      {}ms", result.duration_ms);

    Ok(())
}

/// Run continuous climbing until target D-level is reached.
pub fn climb(target_level: u32, max_cycles: u32, agents_dir: &str) -> Result<()> {
    let config = ClimbConfig {
        target_d_level: target_level,
        max_cycles,
        agents_dir: agents_dir.into(),
        ..ClimbConfig::default()
    };

    println!("╔══ Gym Climbing Loop ══╗");
    println!("║ Target:     D{target_level}");
    println!("║ Max cycles: {max_cycles}");
    println!("╚═══════════════════════╝\n");

    let rt = tokio::runtime::Runtime::new()?;
    let mut history = ClimbHistory::default();
    let history_path = std::path::Path::new("data/knowledge/climb-history.json");

    if history_path.exists()
        && let Ok(h) = ClimbHistory::load(history_path)
    {
        println!(
            "  Loaded history: {} prior cycles, best={:.1}%",
            h.cycles.len(),
            h.best_score() * 100.0
        );
        history = h;
    }

    for cycle_num in 1..=max_cycles {
        println!("\n── Cycle {cycle_num}/{max_cycles} ──");
        let result = rt.block_on(pf_improve::climber::run_cycle(&config, cycle_num));

        let verdict = result.verdict.clone();
        println!(
            "  Score: {:.1}% → {:.1}% [{:?}]",
            result.before_score * 100.0,
            result.after_score * 100.0,
            verdict
        );
        history.cycles.push(result);

        if let Some(parent) = history_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        history
            .save(history_path)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        if verdict == CycleVerdict::Stable {
            println!("\n  Plateau reached — stopping.");
            break;
        }
    }

    println!("\n=== Climbing Summary ===");
    println!("  Total cycles:      {}", history.cycles.len());
    println!("  Best score:        {:.1}%", history.best_score() * 100.0);
    println!(
        "  Total improvement: {:+.1}%",
        history.total_improvement() * 100.0
    );
    println!("  Total cost:        ${:.4}", history.total_cost());

    Ok(())
}

/// Show climb history.
pub fn show_history() -> Result<()> {
    let path = std::path::Path::new("data/knowledge/climb-history.json");
    if !path.exists() {
        println!("No climb history found. Run `improve climb` first.");
        return Ok(());
    }
    let history = ClimbHistory::load(path).map_err(|e| anyhow::anyhow!("{e}"))?;

    println!("=== Climb History ===");
    println!("  Cycles:       {}", history.cycles.len());
    println!("  Best score:   {:.1}%", history.best_score() * 100.0);
    println!("  Latest score: {:.1}%", history.latest_score() * 100.0);
    println!("  Total cost:   ${:.4}", history.total_cost());
    println!();

    for (i, c) in history.cycles.iter().enumerate() {
        println!(
            "  {:>3}. {:.1}% → {:.1}% [{:?}] ({} proposals, {}ms)",
            i + 1,
            c.before_score * 100.0,
            c.after_score * 100.0,
            c.verdict,
            c.proposals_applied,
            c.duration_ms
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_show_history_no_file() {
        // Should not panic when no history exists
        assert!(show_history().is_ok());
    }
}
