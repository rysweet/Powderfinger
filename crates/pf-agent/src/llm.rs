//! LLM client abstraction with cost tracking and OTEL instrumentation.

use async_trait::async_trait;
use pf_otel::{cost, spans};
use serde::{Deserialize, Serialize};
use tracing::Instrument;

/// Request to an LLM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmRequest {
    pub model: String,
    pub system_prompt: String,
    pub messages: Vec<LlmMessage>,
    pub max_tokens: u32,
    pub temperature: f32,
}

/// A single message in an LLM conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

/// Response from an LLM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmResponse {
    pub content: String,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub model: String,
    pub finish_reason: String,
}

impl LlmResponse {
    pub fn cost_usd(&self) -> f64 {
        cost::calculate_cost(&self.model, self.prompt_tokens, self.completion_tokens)
    }

    pub fn total_tokens(&self) -> u32 {
        self.prompt_tokens + self.completion_tokens
    }
}

/// Trait for LLM backends (Azure OpenAI, OpenAI, Anthropic, mock).
#[async_trait]
pub trait LlmClient: Send + Sync {
    async fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError>;
    fn provider(&self) -> &str;
}

/// LLM call errors.
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("API error: {status} — {message}")]
    ApiError { status: u16, message: String },
    #[error("Rate limited, retry after {retry_after_ms}ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("Request timeout after {0}ms")]
    Timeout(u64),
    #[error("Connection error: {0}")]
    Connection(String),
}

/// Mock LLM client for testing.
#[derive(Debug)]
pub struct MockLlmClient {
    pub response: String,
    pub model: String,
}

#[async_trait]
impl LlmClient for MockLlmClient {
    async fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let prompt_tokens = request.system_prompt.len() as u32 / 4
            + request
                .messages
                .iter()
                .map(|m| m.content.len() as u32 / 4)
                .sum::<u32>();
        let completion_tokens = self.response.len() as u32 / 4;
        Ok(LlmResponse {
            content: self.response.clone(),
            prompt_tokens,
            completion_tokens,
            model: self.model.clone(),
            finish_reason: "stop".into(),
        })
    }

    fn provider(&self) -> &str {
        "mock"
    }
}

/// Wrapper that adds OTEL instrumentation to any LlmClient.
pub struct InstrumentedLlmClient<C: LlmClient> {
    inner: C,
    agent_name: String,
}

impl<C: LlmClient> InstrumentedLlmClient<C> {
    pub fn new(inner: C, agent_name: &str) -> Self {
        Self {
            inner,
            agent_name: agent_name.into(),
        }
    }
}

#[async_trait]
impl<C: LlmClient + std::fmt::Debug> LlmClient for InstrumentedLlmClient<C> {
    async fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let span = spans::llm_span(self.inner.provider(), &request.model, &self.agent_name);

        let result = self.inner.complete(request).instrument(span.clone()).await;

        if let Ok(ref resp) = result {
            let cost = resp.cost_usd();
            spans::record_llm_usage(
                &span,
                resp.prompt_tokens,
                resp.completion_tokens,
                cost,
                0, // latency filled by caller
            );
        }

        result
    }

    fn provider(&self) -> &str {
        self.inner.provider()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_client() {
        let client = MockLlmClient {
            response: "Found CWE-89 in SQL config".into(),
            model: "gpt-4o".into(),
        };
        let req = LlmRequest {
            model: "gpt-4o".into(),
            system_prompt: "You are a security analyst.".into(),
            messages: vec![LlmMessage {
                role: "user".into(),
                content: "Analyze this config".into(),
            }],
            max_tokens: 1000,
            temperature: 0.3,
        };
        let resp = client.complete(&req).await.unwrap();
        assert!(resp.content.contains("CWE-89"));
        assert!(resp.prompt_tokens > 0);
        assert!(resp.cost_usd() > 0.0);
    }

    #[test]
    fn test_llm_error_display() {
        let e = LlmError::RateLimited {
            retry_after_ms: 5000,
        };
        assert!(e.to_string().contains("5000"));
    }
}
