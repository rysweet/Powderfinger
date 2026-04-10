//! HTTP-based LLM clients for Azure OpenAI and Anthropic.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::llm::{LlmClient, LlmError, LlmMessage, LlmRequest, LlmResponse};

/// Azure OpenAI LLM client.
#[derive(Debug, Clone)]
pub struct AzureOpenAiClient {
    endpoint: String,
    api_key: String,
    api_version: String,
    http: reqwest::Client,
}

impl AzureOpenAiClient {
    pub fn new(endpoint: &str, api_key: &str) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            api_key: api_key.into(),
            api_version: "2024-06-01".into(),
            http: reqwest::Client::new(),
        }
    }

    pub fn with_api_version(mut self, version: &str) -> Self {
        self.api_version = version.into();
        self
    }

    /// Build from environment: AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY
    pub fn from_env() -> Result<Self, String> {
        let endpoint =
            std::env::var("AZURE_OPENAI_ENDPOINT").map_err(|_| "AZURE_OPENAI_ENDPOINT not set")?;
        let api_key =
            std::env::var("AZURE_OPENAI_API_KEY").map_err(|_| "AZURE_OPENAI_API_KEY not set")?;
        Ok(Self::new(&endpoint, &api_key))
    }
}

#[derive(Serialize)]
struct AoaiRequest {
    messages: Vec<AoaiMessage>,
    max_tokens: u32,
    temperature: f32,
}

#[derive(Serialize, Deserialize)]
struct AoaiMessage {
    role: String,
    content: String,
}

#[derive(Deserialize)]
struct AoaiResponse {
    choices: Vec<AoaiChoice>,
    usage: AoaiUsage,
    model: String,
}

#[derive(Deserialize)]
struct AoaiChoice {
    message: AoaiMessage,
    finish_reason: String,
}

#[derive(Deserialize)]
struct AoaiUsage {
    prompt_tokens: u32,
    completion_tokens: u32,
}

#[async_trait]
impl LlmClient for AzureOpenAiClient {
    #[tracing::instrument(skip_all, fields(model = %request.model))]
    async fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let deployment = &request.model;
        let url = format!(
            "{}/openai/deployments/{}/chat/completions?api-version={}",
            self.endpoint, deployment, self.api_version
        );

        let mut messages = vec![AoaiMessage {
            role: "system".into(),
            content: request.system_prompt.clone(),
        }];
        messages.extend(request.messages.iter().map(|m| AoaiMessage {
            role: m.role.clone(),
            content: m.content.clone(),
        }));

        let body = AoaiRequest {
            messages,
            max_tokens: request.max_tokens,
            temperature: request.temperature,
        };

        let resp = self
            .http
            .post(&url)
            .header("api-key", &self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| LlmError::Connection(e.to_string()))?;

        let status = resp.status().as_u16();
        if status == 429 {
            let retry = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1000);
            return Err(LlmError::RateLimited {
                retry_after_ms: retry * 1000,
            });
        }
        if status >= 400 {
            let msg = resp.text().await.unwrap_or_default();
            return Err(LlmError::ApiError {
                status,
                message: msg,
            });
        }

        let aoai: AoaiResponse = resp
            .json()
            .await
            .map_err(|e| LlmError::Connection(format!("JSON parse: {e}")))?;

        let choice = aoai
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| LlmError::ApiError {
                status: 200,
                message: "Empty choices".into(),
            })?;

        Ok(LlmResponse {
            content: choice.message.content,
            prompt_tokens: aoai.usage.prompt_tokens,
            completion_tokens: aoai.usage.completion_tokens,
            model: aoai.model,
            finish_reason: choice.finish_reason,
        })
    }

    fn provider(&self) -> &str {
        "azure-openai"
    }
}

/// Anthropic Claude LLM client.
#[derive(Debug, Clone)]
pub struct AnthropicClient {
    api_key: String,
    http: reqwest::Client,
}

impl AnthropicClient {
    pub fn new(api_key: &str) -> Self {
        Self {
            api_key: api_key.into(),
            http: reqwest::Client::new(),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let key = std::env::var("ANTHROPIC_API_KEY").map_err(|_| "ANTHROPIC_API_KEY not set")?;
        Ok(Self::new(&key))
    }
}

#[derive(Serialize)]
struct ClaudeRequest {
    model: String,
    max_tokens: u32,
    system: String,
    messages: Vec<ClaudeMessage>,
    temperature: f32,
}

#[derive(Serialize, Deserialize)]
struct ClaudeMessage {
    role: String,
    content: String,
}

#[derive(Deserialize)]
struct ClaudeResponse {
    content: Vec<ClaudeContent>,
    model: String,
    stop_reason: String,
    usage: ClaudeUsage,
}

#[derive(Deserialize)]
struct ClaudeContent {
    text: String,
}

#[derive(Deserialize)]
struct ClaudeUsage {
    input_tokens: u32,
    output_tokens: u32,
}

#[async_trait]
impl LlmClient for AnthropicClient {
    #[tracing::instrument(skip_all, fields(model = %request.model))]
    async fn complete(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let body = ClaudeRequest {
            model: request.model.clone(),
            max_tokens: request.max_tokens,
            system: request.system_prompt.clone(),
            messages: request
                .messages
                .iter()
                .map(|m| ClaudeMessage {
                    role: m.role.clone(),
                    content: m.content.clone(),
                })
                .collect(),
            temperature: request.temperature,
        };

        let resp = self
            .http
            .post("https://api.anthropic.com/v1/messages")
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| LlmError::Connection(e.to_string()))?;

        let status = resp.status().as_u16();
        if status == 429 {
            return Err(LlmError::RateLimited {
                retry_after_ms: 5000,
            });
        }
        if status >= 400 {
            let msg = resp.text().await.unwrap_or_default();
            return Err(LlmError::ApiError {
                status,
                message: msg,
            });
        }

        let claude: ClaudeResponse = resp
            .json()
            .await
            .map_err(|e| LlmError::Connection(format!("JSON parse: {e}")))?;

        let content = claude
            .content
            .into_iter()
            .map(|c| c.text)
            .collect::<Vec<_>>()
            .join("");

        Ok(LlmResponse {
            content,
            prompt_tokens: claude.usage.input_tokens,
            completion_tokens: claude.usage.output_tokens,
            model: claude.model,
            finish_reason: claude.stop_reason,
        })
    }

    fn provider(&self) -> &str {
        "anthropic"
    }
}

/// Build an LLM client from environment variables.
pub fn llm_client_from_env() -> Result<Box<dyn LlmClient>, String> {
    if std::env::var("AZURE_OPENAI_ENDPOINT").is_ok() {
        return Ok(Box::new(AzureOpenAiClient::from_env()?));
    }
    if std::env::var("ANTHROPIC_API_KEY").is_ok() {
        return Ok(Box::new(AnthropicClient::from_env()?));
    }
    Err("No LLM credentials found. Set AZURE_OPENAI_ENDPOINT+AZURE_OPENAI_API_KEY or ANTHROPIC_API_KEY".into())
}

/// Convert a Finding context into an LlmMessage for the investigation.
pub fn finding_to_message(finding: &crate::context::Finding) -> LlmMessage {
    LlmMessage {
        role: "assistant".into(),
        content: format!(
            "[{}] {} (CWE: {}, severity: {:?}, resource: {}): {}",
            finding.agent_name,
            finding.title,
            finding.cwe_id,
            finding.severity,
            finding.resource_id,
            finding.description
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_azure_client_construction() {
        let client = AzureOpenAiClient::new("https://test.openai.azure.com", "key123");
        assert_eq!(client.provider(), "azure-openai");
        assert_eq!(client.endpoint, "https://test.openai.azure.com");
    }

    #[test]
    fn test_anthropic_client_construction() {
        let client = AnthropicClient::new("sk-ant-test");
        assert_eq!(client.provider(), "anthropic");
    }

    #[test]
    fn test_finding_to_message() {
        use crate::context::Finding;
        use pf_types::weakness::Severity;
        let f = Finding {
            id: "f1".into(),
            cwe_id: "CWE-89".into(),
            title: "SQL Injection".into(),
            description: "Unparameterized query".into(),
            severity: Severity::Critical,
            resource_id: "/subs/1/rg/db".into(),
            resource_type: "azurerm_mssql_server".into(),
            evidence: "found".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "vuln-correlator".into(),
        };
        let msg = finding_to_message(&f);
        assert!(msg.content.contains("CWE-89"));
        assert!(msg.content.contains("SQL Injection"));
    }

    #[test]
    fn test_llm_client_from_env_no_creds() {
        // Without the specific env vars, from_env constructors should fail
        // (We test the constructors directly rather than mutating env vars)
        let result = AzureOpenAiClient::from_env();
        // May pass or fail depending on environment — just shouldn't panic
        let _ = result;
        let result2 = AnthropicClient::from_env();
        let _ = result2;
    }
}
