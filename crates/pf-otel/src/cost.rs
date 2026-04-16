//! LLM cost calculator — maps model names to per-token pricing.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Per-token pricing for an LLM model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPricing {
    pub model: String,
    pub prompt_cost_per_1k: f64,
    pub completion_cost_per_1k: f64,
}

/// Calculate the cost of an LLM call in USD.
pub fn calculate_cost(model: &str, prompt_tokens: u32, completion_tokens: u32) -> f64 {
    let pricing = default_pricing();
    // "default" key is always present in default_pricing(), so the fallback is safe.
    let p = pricing
        .get(model)
        .or_else(|| pricing.get("default"))
        .expect("default_pricing() must contain a \"default\" entry");
    let prompt_cost = (prompt_tokens as f64 / 1000.0) * p.prompt_cost_per_1k;
    let completion_cost = (completion_tokens as f64 / 1000.0) * p.completion_cost_per_1k;
    prompt_cost + completion_cost
}

/// Default pricing table for common models (USD per 1K tokens).
fn default_pricing() -> HashMap<&'static str, ModelPricing> {
    let entries: Vec<(&str, f64, f64)> = vec![
        ("gpt-4o", 0.0025, 0.010),
        ("gpt-4o-mini", 0.00015, 0.0006),
        ("gpt-4-turbo", 0.01, 0.03),
        ("gpt-4", 0.03, 0.06),
        ("gpt-3.5-turbo", 0.0005, 0.0015),
        ("claude-3-5-sonnet", 0.003, 0.015),
        ("claude-3-opus", 0.015, 0.075),
        ("claude-3-haiku", 0.00025, 0.00125),
        ("claude-sonnet-4", 0.003, 0.015),
        ("claude-opus-4", 0.015, 0.075),
        ("default", 0.005, 0.015),
    ];
    let mut map = HashMap::new();
    for (model, prompt, completion) in entries {
        map.insert(
            model,
            ModelPricing {
                model: model.to_string(),
                prompt_cost_per_1k: prompt,
                completion_cost_per_1k: completion,
            },
        );
    }
    map
}

/// Accumulated cost tracking for a session/workflow.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CostAccumulator {
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_cost_usd: f64,
    pub calls: u64,
    pub per_model: HashMap<String, ModelCost>,
    pub per_agent: HashMap<String, ModelCost>,
}

/// Cost breakdown for a single model or agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelCost {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    pub calls: u64,
}

impl CostAccumulator {
    pub fn record(&mut self, model: &str, agent: &str, prompt_tokens: u32, completion_tokens: u32) {
        let cost = calculate_cost(model, prompt_tokens, completion_tokens);
        self.total_prompt_tokens += prompt_tokens as u64;
        self.total_completion_tokens += completion_tokens as u64;
        self.total_cost_usd += cost;
        self.calls += 1;

        let model_entry = self.per_model.entry(model.to_string()).or_default();
        model_entry.prompt_tokens += prompt_tokens as u64;
        model_entry.completion_tokens += completion_tokens as u64;
        model_entry.cost_usd += cost;
        model_entry.calls += 1;

        let agent_entry = self.per_agent.entry(agent.to_string()).or_default();
        agent_entry.prompt_tokens += prompt_tokens as u64;
        agent_entry.completion_tokens += completion_tokens as u64;
        agent_entry.cost_usd += cost;
        agent_entry.calls += 1;
    }

    pub fn total_tokens(&self) -> u64 {
        self.total_prompt_tokens + self.total_completion_tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_cost_known_model() {
        let cost = calculate_cost("gpt-4o", 1000, 500);
        // prompt: 1.0 * 0.0025 = 0.0025, completion: 0.5 * 0.010 = 0.005
        let expected = 0.0025 + 0.005;
        assert!(
            (cost - expected).abs() < 1e-6,
            "cost={cost}, expected={expected}"
        );
    }

    #[test]
    fn test_calculate_cost_unknown_model() {
        let cost = calculate_cost("unknown-model-v99", 2000, 1000);
        // Uses default pricing: prompt: 2.0 * 0.005 = 0.01, completion: 1.0 * 0.015 = 0.015
        assert!((cost - 0.025).abs() < 1e-6);
    }

    #[test]
    fn test_cost_accumulator() {
        let mut acc = CostAccumulator::default();
        acc.record("gpt-4o", "vuln-correlator", 500, 200);
        acc.record("gpt-4o", "misconfig-auditor", 300, 100);
        assert_eq!(acc.calls, 2);
        assert_eq!(acc.total_prompt_tokens, 800);
        assert_eq!(acc.total_completion_tokens, 300);
        assert!(acc.total_cost_usd > 0.0);
        assert_eq!(acc.per_model.get("gpt-4o").unwrap().calls, 2);
        assert_eq!(acc.per_agent.len(), 2);
    }

    #[test]
    fn test_accumulator_total_tokens() {
        let mut acc = CostAccumulator::default();
        acc.record("gpt-4o-mini", "test", 1000, 500);
        assert_eq!(acc.total_tokens(), 1500);
    }
}
