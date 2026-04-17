//! CLI handler for `powderfinger scanner` subcommands.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pf_investigate::metrics::{
    self, BenchmarkCorpus, RuleMetrics, evaluate_scanner_against_benchmark,
};

use crate::ScannerAction;

pub fn run(action: ScannerAction) -> Result<()> {
    match action {
        ScannerAction::Metrics {
            format,
            output,
            corpus,
        } => metrics_cmd(&format, output.as_deref(), corpus.as_deref()),
    }
}

fn metrics_cmd(format: &str, output: Option<&str>, corpus: Option<&str>) -> Result<()> {
    let corpus = load_corpus(corpus)?;
    let rule_metrics = evaluate_scanner_against_benchmark(&corpus.cases);
    let rendered = render(&rule_metrics, format)?;

    match output {
        Some(path) => std::fs::write(path, &rendered)
            .with_context(|| format!("writing metrics report to {path}"))?,
        None => print!("{rendered}"),
    }
    Ok(())
}

fn load_corpus(explicit: Option<&str>) -> Result<BenchmarkCorpus> {
    if let Some(p) = explicit {
        let path = PathBuf::from(p);
        return metrics::load_corpus(&path)
            .with_context(|| format!("loading benchmark corpus at {}", path.display()));
    }
    match metrics::load_default_corpus() {
        Ok(c) => Ok(c),
        Err(metrics::MetricsError::NotFound(paths)) => {
            anyhow::bail!(
                "no benchmark corpus found. Searched: {}\nSet POWDERFINGER_BENCHMARK_CORPUS or pass --corpus <path>.",
                paths
                    .iter()
                    .map(|p: &std::path::PathBuf| Path::new(p).display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Err(e) => Err(e.into()),
    }
}

fn render(metrics: &[RuleMetrics], format: &str) -> Result<String> {
    match format {
        "table" => Ok(metrics::format_table(metrics)),
        "markdown" | "md" => Ok(metrics::format_markdown(metrics)),
        "json" => metrics::format_json(metrics).map_err(Into::into),
        other => anyhow::bail!("unknown format '{other}'. Expected: table, json, markdown"),
    }
}
