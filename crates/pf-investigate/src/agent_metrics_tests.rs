use super::*;
use pf_agent::result::{AgentFinding, AgentResult, AgentStatus};
use pf_types::weakness::Severity;

fn make_result(
    name: &str,
    duration_ms: u64,
    tokens: u32,
    findings: usize,
    conf: f64,
) -> AgentResult {
    let mut r = AgentResult::empty(name, "gpt-4o");
    r.duration_ms = duration_ms;
    r.prompt_tokens = tokens;
    r.completion_tokens = tokens / 2;
    r.cost_usd = 0.001 * tokens as f64;
    r.confidence = conf;
    r.findings = (0..findings)
        .map(|i| AgentFinding {
            cwe_id: format!("CWE-{}", 100 + i),
            title: format!("finding-{i}"),
            description: "test".into(),
            severity: Severity::High,
            resource_id: "r1".into(),
            resource_type: "sql".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: conf,
        })
        .collect();
    r
}

#[test]
fn test_collect_metrics_basic() {
    let results = vec![
        make_result("vuln-correlator", 1200, 500, 3, 0.85),
        make_result("misconfig-auditor", 800, 300, 1, 0.70),
    ];
    let metrics = collect_agent_metrics(&results);
    assert_eq!(metrics.len(), 2);
    assert_eq!(metrics[0].agent_name, "vuln-correlator");
    assert_eq!(metrics[0].duration_ms, 1200);
    assert_eq!(metrics[0].total_tokens, 750); // 500 + 250
    assert_eq!(metrics[0].finding_count, 3);
    assert_eq!(metrics[1].error_count, 0);
}

#[test]
fn test_collect_metrics_error_counting() {
    let mut r = make_result("fail-agent", 5000, 100, 0, 0.0);
    r.status = AgentStatus::Failed;
    let mut t = make_result("timeout-agent", 30000, 50, 0, 0.0);
    t.status = AgentStatus::Timeout;
    let ok = make_result("ok-agent", 100, 200, 1, 0.9);

    let metrics = collect_agent_metrics(&[r, t, ok]);
    assert_eq!(metrics[0].error_count, 1);
    assert_eq!(metrics[1].error_count, 1);
    assert_eq!(metrics[2].error_count, 0);
}

#[test]
fn test_summarize_basic() {
    let results = vec![
        make_result("a1", 1000, 400, 2, 0.80),
        make_result("a2", 2000, 600, 3, 0.90),
        make_result("a3", 500, 200, 1, 0.70),
    ];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);

    assert_eq!(summary.total_agents, 3);
    assert_eq!(summary.total_duration_ms, 3500);
    assert_eq!(summary.total_findings, 6);
    assert!((summary.avg_latency_ms - 3500.0 / 3.0).abs() < 0.01);
    assert!((summary.avg_confidence - 0.80).abs() < 0.01);
    assert_eq!(summary.error_rate, 0.0);
}

#[test]
fn test_summarize_top5_ordering() {
    let results = vec![
        make_result("slow", 5000, 100, 0, 0.5),
        make_result("fast", 100, 100, 10, 0.9),
        make_result("medium", 2000, 1000, 5, 0.7),
    ];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);

    assert_eq!(summary.slowest_agents[0].agent_name, "slow");
    assert_eq!(summary.most_productive_agents[0].agent_name, "fast");
    assert_eq!(summary.most_expensive_agents[0].agent_name, "medium");
}

#[test]
fn test_summarize_empty() {
    let summary = summarize(&[]);
    assert_eq!(summary.total_agents, 0);
    assert_eq!(summary.total_duration_ms, 0);
    assert_eq!(summary.total_tokens, 0);
    assert_eq!(summary.avg_latency_ms, 0.0);
    assert!(summary.slowest_agents.is_empty());
}

#[test]
fn test_summarize_single_agent() {
    let metrics = collect_agent_metrics(&[make_result("solo", 1500, 300, 2, 0.95)]);
    let summary = summarize(&metrics);
    assert_eq!(summary.total_agents, 1);
    assert_eq!(summary.slowest_agents.len(), 1);
    assert_eq!(summary.avg_latency_ms, 1500.0);
}

#[test]
fn test_format_stats_table_contains_headers_and_agents() {
    let results = vec![
        make_result("vuln-correlator", 1200, 500, 3, 0.85),
        make_result("misconfig-auditor", 800, 300, 1, 0.70),
    ];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);
    let table = format_stats_table(&summary, &metrics);

    assert!(table.contains("Agent Performance Dashboard"));
    assert!(table.contains("vuln-correlator"));
    assert!(table.contains("misconfig-auditor"));
    assert!(table.contains("TOTAL"));
    assert!(table.contains("Latency"));
    assert!(table.contains("Slowest agents"));
}

#[test]
fn test_format_stats_table_sorted_by_latency() {
    let results = vec![
        make_result("fast", 100, 100, 0, 0.5),
        make_result("slow", 5000, 100, 0, 0.5),
    ];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);
    let table = format_stats_table(&summary, &metrics);

    let slow_pos = table.find("slow").unwrap();
    let fast_pos = table.find("fast").unwrap();
    assert!(slow_pos < fast_pos, "slow agent should appear before fast");
}

#[test]
fn test_format_stats_json_valid() {
    let results = vec![make_result("agent-a", 1000, 200, 2, 0.8)];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);
    let json = format_stats_json(&summary, &metrics).unwrap();

    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(parsed["summary"]["total_agents"].as_u64() == Some(1));
    assert!(parsed["agents"].as_array().unwrap().len() == 1);
    assert_eq!(parsed["agents"][0]["agent_name"].as_str(), Some("agent-a"));
}

#[test]
fn test_format_stats_json_empty() {
    let summary = summarize(&[]);
    let json = format_stats_json(&summary, &[]).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["summary"]["total_agents"].as_u64(), Some(0));
    assert!(parsed["agents"].as_array().unwrap().is_empty());
}

#[test]
fn test_agent_metrics_serde_roundtrip() {
    let results = vec![make_result("roundtrip", 999, 400, 2, 0.77)];
    let metrics = collect_agent_metrics(&results);
    let json = serde_json::to_string(&metrics[0]).unwrap();
    let deser: AgentMetrics = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.agent_name, "roundtrip");
    assert_eq!(deser.duration_ms, 999);
    assert_eq!(deser.finding_count, 2);
}

#[test]
fn test_summary_serde_roundtrip() {
    let metrics = collect_agent_metrics(&[make_result("s", 100, 50, 1, 0.9)]);
    let summary = summarize(&metrics);
    let json = serde_json::to_string(&summary).unwrap();
    let deser: AgentMetricsSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.total_agents, 1);
    assert_eq!(deser.total_findings, 1);
}

#[test]
fn test_long_agent_name_truncated_in_table() {
    let results = vec![make_result(
        "very-long-agent-name-that-exceeds-limit",
        1000,
        100,
        1,
        0.5,
    )];
    let metrics = collect_agent_metrics(&results);
    let summary = summarize(&metrics);
    let table = format_stats_table(&summary, &metrics);
    assert!(table.contains("…"), "long names should be truncated with …");
}
