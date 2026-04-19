//! Agent-level performance metrics collection and reporting.
//!
//! Collects per-agent timing, token usage, finding counts, and confidence
//! from [`AgentResult`]s, then produces ranked summaries and formatted
//! output for CLI dashboards or JSON export.

use pf_agent::result::{AgentResult, AgentStatus};
use serde::{Deserialize, Serialize};

/// Performance metrics for a single agent execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMetrics {
    pub agent_name: String,
    pub model: String,
    pub duration_ms: u64,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    pub cost_usd: f64,
    pub finding_count: usize,
    pub confidence: f64,
    pub error_count: usize,
}

/// Ranked entry used in top-N lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedAgent {
    pub agent_name: String,
    pub value: f64,
}

/// Aggregate summary across all agents in an investigation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMetricsSummary {
    pub total_agents: usize,
    pub total_duration_ms: u64,
    pub total_tokens: u64,
    pub total_cost_usd: f64,
    pub total_findings: usize,
    pub avg_latency_ms: f64,
    pub avg_confidence: f64,
    pub error_rate: f64,
    pub slowest_agents: Vec<RankedAgent>,
    pub most_expensive_agents: Vec<RankedAgent>,
    pub most_productive_agents: Vec<RankedAgent>,
}

/// Collect per-agent metrics from a slice of results.
pub fn collect_agent_metrics(results: &[AgentResult]) -> Vec<AgentMetrics> {
    results
        .iter()
        .map(|r| {
            let error_count = match r.status {
                AgentStatus::Failed | AgentStatus::Timeout => 1,
                _ => 0,
            };
            AgentMetrics {
                agent_name: r.agent_name.clone(),
                model: r.model.clone(),
                duration_ms: r.duration_ms,
                prompt_tokens: r.prompt_tokens,
                completion_tokens: r.completion_tokens,
                total_tokens: r.total_tokens(),
                cost_usd: r.cost_usd,
                finding_count: r.findings.len(),
                confidence: r.confidence,
                error_count,
            }
        })
        .collect()
}

/// Compute aggregate summary with top-5 ranked lists.
pub fn summarize(metrics: &[AgentMetrics]) -> AgentMetricsSummary {
    if metrics.is_empty() {
        return AgentMetricsSummary {
            total_agents: 0,
            total_duration_ms: 0,
            total_tokens: 0,
            total_cost_usd: 0.0,
            total_findings: 0,
            avg_latency_ms: 0.0,
            avg_confidence: 0.0,
            error_rate: 0.0,
            slowest_agents: vec![],
            most_expensive_agents: vec![],
            most_productive_agents: vec![],
        };
    }

    let n = metrics.len();
    let total_duration_ms: u64 = metrics.iter().map(|m| m.duration_ms).sum();
    let total_tokens: u64 = metrics.iter().map(|m| m.total_tokens as u64).sum();
    let total_cost_usd: f64 = metrics.iter().map(|m| m.cost_usd).sum();
    let total_findings: usize = metrics.iter().map(|m| m.finding_count).sum();
    let total_errors: usize = metrics.iter().map(|m| m.error_count).sum();
    let avg_confidence: f64 = metrics.iter().map(|m| m.confidence).sum::<f64>() / n as f64;

    let slowest_agents = top_n(metrics, 5, |m| m.duration_ms as f64);
    let most_expensive_agents = top_n(metrics, 5, |m| m.cost_usd);
    let most_productive_agents = top_n(metrics, 5, |m| m.finding_count as f64);

    AgentMetricsSummary {
        total_agents: n,
        total_duration_ms,
        total_tokens,
        total_cost_usd,
        total_findings,
        avg_latency_ms: total_duration_ms as f64 / n as f64,
        avg_confidence,
        error_rate: total_errors as f64 / n as f64,
        slowest_agents,
        most_expensive_agents,
        most_productive_agents,
    }
}

/// Extract top-N agents by a given numeric extractor, descending.
fn top_n(metrics: &[AgentMetrics], n: usize, f: fn(&AgentMetrics) -> f64) -> Vec<RankedAgent> {
    let mut ranked: Vec<_> = metrics
        .iter()
        .map(|m| RankedAgent {
            agent_name: m.agent_name.clone(),
            value: f(m),
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.value
            .partial_cmp(&a.value)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    ranked.truncate(n);
    ranked
}

/// Format a text-mode stats table sorted by latency descending.
pub fn format_stats_table(summary: &AgentMetricsSummary, metrics: &[AgentMetrics]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n{:=<78}\n Agent Performance Dashboard ({} agents)\n{:=<78}\n\n",
        "", summary.total_agents, ""
    ));

    // Header
    out.push_str(&format!(
        "{:<24} {:>10} {:>10} {:>10} {:>10} {:>10}\n",
        "Agent", "Latency", "Tokens", "Cost($)", "Findings", "Confid."
    ));
    out.push_str(&format!("{:-<78}\n", ""));

    // Rows sorted by latency descending
    let mut sorted: Vec<_> = metrics.iter().collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.duration_ms));

    for m in &sorted {
        let name = if m.agent_name.len() > 23 {
            format!("{}…", &m.agent_name[..22])
        } else {
            m.agent_name.clone()
        };
        out.push_str(&format!(
            "{:<24} {:>8}ms {:>10} {:>10.4} {:>10} {:>9.1}%\n",
            name,
            m.duration_ms,
            m.total_tokens,
            m.cost_usd,
            m.finding_count,
            m.confidence * 100.0,
        ));
    }

    // Summary row
    out.push_str(&format!("{:-<78}\n", ""));
    out.push_str(&format!(
        "{:<24} {:>8}ms {:>10} {:>10.4} {:>10} {:>9.1}%\n",
        "TOTAL",
        summary.total_duration_ms,
        summary.total_tokens,
        summary.total_cost_usd,
        summary.total_findings,
        summary.avg_confidence * 100.0,
    ));
    out.push_str(&format!(
        "Avg latency: {:.0}ms | Error rate: {:.1}%\n",
        summary.avg_latency_ms,
        summary.error_rate * 100.0
    ));

    // Top-5 lists
    if !summary.slowest_agents.is_empty() {
        out.push_str("\nSlowest agents:\n");
        for (i, a) in summary.slowest_agents.iter().enumerate() {
            out.push_str(&format!(
                "  {}. {} ({:.0}ms)\n",
                i + 1,
                a.agent_name,
                a.value
            ));
        }
    }
    if !summary.most_expensive_agents.is_empty() {
        out.push_str("\nMost expensive agents:\n");
        for (i, a) in summary.most_expensive_agents.iter().enumerate() {
            out.push_str(&format!(
                "  {}. {} (${:.4})\n",
                i + 1,
                a.agent_name,
                a.value
            ));
        }
    }
    if !summary.most_productive_agents.is_empty() {
        out.push_str("\nMost productive agents (by findings):\n");
        for (i, a) in summary.most_productive_agents.iter().enumerate() {
            out.push_str(&format!(
                "  {}. {} ({} findings)\n",
                i + 1,
                a.agent_name,
                a.value as usize
            ));
        }
    }

    out
}

/// Serialize summary and per-agent metrics as JSON for external dashboards.
pub fn format_stats_json(
    summary: &AgentMetricsSummary,
    metrics: &[AgentMetrics],
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Export<'a> {
        summary: &'a AgentMetricsSummary,
        agents: &'a [AgentMetrics],
    }
    serde_json::to_string_pretty(&Export {
        summary,
        agents: metrics,
    })
}

#[cfg(test)]
#[path = "agent_metrics_tests.rs"]
mod tests;
