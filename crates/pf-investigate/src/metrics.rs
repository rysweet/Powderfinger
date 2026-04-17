//! Precision / recall / F1 measurement for the static scanner against an
//! OWASP Benchmark-style corpus of tagged Azure resources.
//!
//! Each [`BenchmarkCase`] carries a set of resources plus the CWEs a perfect
//! detector *should* flag. We run [`crate::scanner::StaticScanner`] against
//! the resources, collect the distinct `cwe_id`s, and bucket each
//! `(case, cwe)` pair into TP / FP / FN to produce [`RuleMetrics`] per CWE.
//!
//! When the full OWASP Benchmark v1.2 corpus is not available on disk (the
//! `data/owasp-benchmark/` directory), callers fall back to the curated
//! subset shipped at `tests/fixtures/benchmark-subset.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pf_agent::context::AzureResource;
use serde::{Deserialize, Serialize};

use crate::scanner::StaticScanner;

/// A single tagged benchmark case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkCase {
    /// Stable identifier (e.g. `BenchmarkTest00001`).
    pub id: String,
    /// CWEs a perfect scanner should flag for this case. Empty for "clean".
    #[serde(default)]
    pub expected_cwes: Vec<String>,
    /// Azure resources fed into the scanner.
    pub resources: Vec<AzureResource>,
}

/// Per-rule (per-CWE) confusion-matrix metrics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleMetrics {
    pub cwe: String,
    pub tp: u32,
    pub fp: u32,
    pub fn_: u32,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

impl RuleMetrics {
    fn from_counts(cwe: String, tp: u32, fp: u32, fn_: u32) -> Self {
        let precision = safe_div(tp as f64, (tp + fp) as f64);
        let recall = safe_div(tp as f64, (tp + fn_) as f64);
        let f1 = if precision + recall == 0.0 {
            0.0
        } else {
            2.0 * precision * recall / (precision + recall)
        };
        Self {
            cwe,
            tp,
            fp,
            fn_,
            precision,
            recall,
            f1,
        }
    }
}

fn safe_div(n: f64, d: f64) -> f64 {
    if d == 0.0 { 0.0 } else { n / d }
}

/// Shape of the JSON fixture / corpus file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkCorpus {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub source: String,
    pub cases: Vec<BenchmarkCase>,
}

/// Error type for corpus discovery / loading.
#[derive(Debug, thiserror::Error)]
pub enum MetricsError {
    #[error("no benchmark corpus found at any of: {0:?}")]
    NotFound(Vec<PathBuf>),
    #[error("io error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse corpus at {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Candidate paths (in preference order) for the benchmark corpus.
pub fn default_corpus_candidates() -> Vec<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut paths = vec![
        cwd.join("data/owasp-benchmark/benchmark-v1.2.json"),
        cwd.join("data/owasp-benchmark/cases.json"),
        cwd.join("tests/fixtures/benchmark-subset.json"),
    ];
    if let Ok(env_path) = std::env::var("POWDERFINGER_BENCHMARK_CORPUS") {
        paths.insert(0, PathBuf::from(env_path));
    }
    paths
}

/// Load a corpus from the first candidate path that exists.
pub fn load_default_corpus() -> Result<BenchmarkCorpus, MetricsError> {
    let candidates = default_corpus_candidates();
    for p in &candidates {
        if p.exists() {
            return load_corpus(p);
        }
    }
    Err(MetricsError::NotFound(candidates))
}

/// Load and parse a corpus JSON file.
pub fn load_corpus(path: &Path) -> Result<BenchmarkCorpus, MetricsError> {
    let bytes = std::fs::read(path).map_err(|source| MetricsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| MetricsError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

/// Evaluate the default static scanner against every case in the corpus and
/// return per-CWE metrics sorted deterministically by CWE id.
pub fn evaluate_scanner_against_benchmark(benchmark_cases: &[BenchmarkCase]) -> Vec<RuleMetrics> {
    let scanner = StaticScanner::new();
    evaluate_with_scanner(&scanner, benchmark_cases)
}

/// Like [`evaluate_scanner_against_benchmark`] but accepts a caller-provided
/// scanner — useful for tests and rule-subset experiments.
pub fn evaluate_with_scanner(
    scanner: &StaticScanner,
    benchmark_cases: &[BenchmarkCase],
) -> Vec<RuleMetrics> {
    #[derive(Default, Clone, Copy)]
    struct Counts {
        tp: u32,
        fp: u32,
        fn_: u32,
    }
    let mut counts: BTreeMap<String, Counts> = BTreeMap::new();

    for case in benchmark_cases {
        let findings = scanner.scan(&case.resources);
        let flagged: std::collections::BTreeSet<String> =
            findings.iter().map(|f| f.cwe_id.clone()).collect();
        let expected: std::collections::BTreeSet<String> =
            case.expected_cwes.iter().cloned().collect();

        for cwe in flagged.intersection(&expected) {
            counts.entry(cwe.clone()).or_default().tp += 1;
        }
        for cwe in flagged.difference(&expected) {
            counts.entry(cwe.clone()).or_default().fp += 1;
        }
        for cwe in expected.difference(&flagged) {
            counts.entry(cwe.clone()).or_default().fn_ += 1;
        }
    }

    let mut metrics: Vec<RuleMetrics> = counts
        .into_iter()
        .map(|(cwe, c)| RuleMetrics::from_counts(cwe, c.tp, c.fp, c.fn_))
        .collect();
    metrics.sort_by(|a, b| {
        b.f1.partial_cmp(&a.f1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.cwe.cmp(&b.cwe))
    });
    metrics
}

/// Render metrics as a plain-text table (fixed-width columns).
pub fn format_table(metrics: &[RuleMetrics]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<10} {:>5} {:>5} {:>5} {:>10} {:>10} {:>10}\n",
        "CWE", "TP", "FP", "FN", "Precision", "Recall", "F1"
    ));
    out.push_str(&"-".repeat(62));
    out.push('\n');
    for m in metrics {
        out.push_str(&format!(
            "{:<10} {:>5} {:>5} {:>5} {:>10.3} {:>10.3} {:>10.3}\n",
            m.cwe, m.tp, m.fp, m.fn_, m.precision, m.recall, m.f1
        ));
    }
    out
}

/// Render metrics as a GitHub-flavored Markdown table.
pub fn format_markdown(metrics: &[RuleMetrics]) -> String {
    let mut out = String::new();
    out.push_str("| CWE | TP | FP | FN | Precision | Recall | F1 |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
    for m in metrics {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {:.3} | {:.3} | {:.3} |\n",
            m.cwe, m.tp, m.fp, m.fn_, m.precision, m.recall, m.f1
        ));
    }
    out
}

/// Render metrics as a JSON array.
pub fn format_json(metrics: &[RuleMetrics]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_agent::context::AzureResource;
    use std::collections::HashMap;

    fn storage(name: &str, props: &[(&str, serde_json::Value)]) -> AzureResource {
        let mut properties = HashMap::new();
        for (k, v) in props {
            properties.insert((*k).to_string(), v.clone());
        }
        AzureResource {
            resource_id: format!("/sub/rg/x/{name}"),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            name: name.into(),
            resource_group: "rg".into(),
            location: "eastus".into(),
            properties,
        }
    }

    #[test]
    fn perfect_detection_yields_f1_one() {
        let case = BenchmarkCase {
            id: "t1".into(),
            expected_cwes: vec!["CWE-284".into()],
            resources: vec![storage(
                "bad",
                &[
                    ("allowBlobPublicAccess", serde_json::Value::Bool(true)),
                    (
                        "minimumTlsVersion",
                        serde_json::Value::String("TLS1_2".into()),
                    ),
                    ("supportsHttpsTrafficOnly", serde_json::Value::Bool(true)),
                ],
            )],
        };
        let metrics = evaluate_scanner_against_benchmark(&[case]);
        let m = metrics
            .iter()
            .find(|m| m.cwe == "CWE-284")
            .expect("CWE-284 metrics");
        assert_eq!(m.tp, 1);
        assert_eq!(m.fp, 0);
        assert_eq!(m.fn_, 0);
        assert!((m.precision - 1.0).abs() < 1e-9);
        assert!((m.recall - 1.0).abs() < 1e-9);
        assert!((m.f1 - 1.0).abs() < 1e-9);
    }

    #[test]
    fn zero_tp_all_false_negatives() {
        // Expect CWE-89 (SQLi) but scanner has no rule that will fire on a
        // benign storage account → FN=1, TP=0, precision=0, recall=0, F1=0.
        let case = BenchmarkCase {
            id: "t2".into(),
            expected_cwes: vec!["CWE-89".into()],
            resources: vec![storage(
                "clean",
                &[
                    ("allowBlobPublicAccess", serde_json::Value::Bool(false)),
                    (
                        "minimumTlsVersion",
                        serde_json::Value::String("TLS1_2".into()),
                    ),
                    ("supportsHttpsTrafficOnly", serde_json::Value::Bool(true)),
                ],
            )],
        };
        let metrics = evaluate_scanner_against_benchmark(&[case]);
        let m = metrics
            .iter()
            .find(|m| m.cwe == "CWE-89")
            .expect("CWE-89 metrics");
        assert_eq!(m.tp, 0);
        assert_eq!(m.fn_, 1);
        assert_eq!(m.precision, 0.0);
        assert_eq!(m.recall, 0.0);
        assert_eq!(m.f1, 0.0);
    }

    #[test]
    fn zero_fp_when_expectation_matches_flags() {
        // Resource has public blobs; we only *expect* CWE-284 and the rule
        // fires for exactly that CWE → FP should be 0 for CWE-284.
        let case = BenchmarkCase {
            id: "t3".into(),
            expected_cwes: vec!["CWE-284".into()],
            resources: vec![storage(
                "pub",
                &[
                    ("allowBlobPublicAccess", serde_json::Value::Bool(true)),
                    (
                        "minimumTlsVersion",
                        serde_json::Value::String("TLS1_2".into()),
                    ),
                    ("supportsHttpsTrafficOnly", serde_json::Value::Bool(true)),
                ],
            )],
        };
        let metrics = evaluate_scanner_against_benchmark(&[case]);
        let m = metrics
            .iter()
            .find(|m| m.cwe == "CWE-284")
            .expect("CWE-284 metrics");
        assert_eq!(m.fp, 0);
        assert_eq!(m.tp, 1);
    }

    #[test]
    fn false_positive_counted_when_unexpected_cwe_fires() {
        // Resource is fully insecure but we only *expect* CWE-284. The
        // CWE-311 rule will still flag → FP=1 for CWE-311.
        let case = BenchmarkCase {
            id: "t4".into(),
            expected_cwes: vec!["CWE-284".into()],
            resources: vec![storage(
                "bad",
                &[
                    ("allowBlobPublicAccess", serde_json::Value::Bool(true)),
                    (
                        "minimumTlsVersion",
                        serde_json::Value::String("TLS1_0".into()),
                    ),
                    ("supportsHttpsTrafficOnly", serde_json::Value::Bool(false)),
                ],
            )],
        };
        let metrics = evaluate_scanner_against_benchmark(&[case]);
        let m = metrics
            .iter()
            .find(|m| m.cwe == "CWE-311")
            .expect("CWE-311 metrics");
        assert!(m.fp >= 1);
        assert_eq!(m.tp, 0);
    }

    #[test]
    fn format_table_and_markdown_are_non_empty() {
        let metrics = vec![RuleMetrics::from_counts("CWE-284".into(), 3, 1, 1)];
        let t = format_table(&metrics);
        let md = format_markdown(&metrics);
        let js = format_json(&metrics).unwrap();
        assert!(t.contains("CWE-284"));
        assert!(md.contains("| CWE-284 |"));
        assert!(js.contains("\"cwe\""));
    }

    #[test]
    fn loads_curated_fixture_if_present() {
        // Best-effort: only asserts when the fixture is reachable from the
        // workspace root.
        if let Ok(corpus) = load_default_corpus() {
            assert!(!corpus.cases.is_empty());
            let metrics = evaluate_scanner_against_benchmark(&corpus.cases);
            // Metrics may be empty if no CWEs are expected/flagged, but the
            // function must not panic.
            let _ = format_markdown(&metrics);
        }
    }
}
