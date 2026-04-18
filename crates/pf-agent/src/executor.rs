//! RustyClawd-backed agent executor for investigation agents.
//!
//! Bridges Powderfinger's AgentCard system with RustyClawd's LLM client
//! and tool execution loop. Each investigation agent is instantiated from
//! its markdown card, gets a RustyClawd `Client` for LLM calls, and uses
//! `execute_with_tools` for the full ReAct loop.

pub use crate::executor_helpers::build_rustyclawd_client;
use crate::executor_helpers::{normalize_model, tool_schema};

use crate::card::AgentCard;
use crate::context::InvestigationContext;
use crate::result::{AgentFinding, AgentResult, AgentStatus};
use crate::tools::{ToolParams, ToolRegistry};
use crate::{Agent, AgentError};
use async_trait::async_trait;
use pf_types::weakness::Severity;
use rustyclawd_core::client::types::{ContentBlock, Message, ToolDefinition};
use rustyclawd_core::client::{Client, CreateMessageRequest};
use std::collections::HashMap;
use std::sync::Arc;

const MAX_TOOL_OUTPUT_LEN: usize = 4000;

/// Maximum number of distinct resource types listed in the agent prompt's
/// resource summary. Beyond this, a "... and N more" tail is emitted.
const RESOURCE_TYPES_PROMPT_LIMIT: usize = 15;

/// Maximum number of prior findings injected into the agent prompt. Findings
/// are sorted by severity before truncation so the most important ones are
/// preserved when the cap is hit.
const FINDINGS_PROMPT_LIMIT: usize = 20;

/// Numeric ordering for [`Severity`] (lower = more severe). Used to sort
/// findings before truncation in the prompt builder.
fn severity_rank(sev: &Severity) -> u8 {
    match sev {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    }
}

/// An investigation agent backed by RustyClawd's LLM client + tool loop.
pub struct InvestigationAgent {
    card: AgentCard,
    client: Arc<Client>,
    tools: Arc<ToolRegistry>,
}

impl std::fmt::Debug for InvestigationAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvestigationAgent")
            .field("name", &self.card.name)
            .field("role", &self.card.role)
            .field("model", &self.card.model)
            .finish()
    }
}

impl InvestigationAgent {
    pub fn new(card: AgentCard, client: Arc<Client>, tools: Arc<ToolRegistry>) -> Self {
        Self {
            card,
            client,
            tools,
        }
    }

    /// Build RustyClawd ToolDefinitions from the registry, filtered to card's tool list.
    fn tool_definitions(&self) -> Vec<ToolDefinition> {
        let available = self.tools.list();
        let requested: Vec<&str> = if self.card.tools.is_empty() {
            available.clone()
        } else {
            self.card
                .tools
                .iter()
                .filter(|t| available.contains(&t.as_str()))
                .map(|s| s.as_str())
                .collect()
        };

        requested
            .into_iter()
            .filter_map(|name| {
                self.tools
                    .get(name)
                    .map(|tool| ToolDefinition::new(name, tool.description(), tool_schema(name)))
            })
            .collect()
    }

    /// Build the system prompt with investigation context injected.
    fn build_system_prompt(&self, ctx: &InvestigationContext) -> String {
        let mut prompt = self.card.system_prompt.clone();
        prompt.push_str("\n\n## Investigation Context\n");
        prompt.push_str(&format!("- Tenant: {}\n", ctx.tenant_id));
        prompt.push_str(&format!("- Resources scanned: {}\n", ctx.resources.len()));
        prompt.push_str(&format!("- Existing findings: {}\n", ctx.findings.len()));

        if !ctx.resources.is_empty() {
            prompt.push_str("\n### Resource Summary\n");
            let mut type_counts: HashMap<&str, usize> = HashMap::new();
            for r in &ctx.resources {
                *type_counts.entry(&r.resource_type).or_default() += 1;
            }
            let mut sorted: Vec<_> = type_counts.into_iter().collect();
            sorted.sort_by_key(|item| std::cmp::Reverse(item.1));
            for (rtype, count) in sorted.iter().take(RESOURCE_TYPES_PROMPT_LIMIT) {
                prompt.push_str(&format!("- {rtype}: {count}\n"));
            }
            if sorted.len() > RESOURCE_TYPES_PROMPT_LIMIT {
                prompt.push_str(&format!(
                    "... and {} more resource types\n",
                    sorted.len() - RESOURCE_TYPES_PROMPT_LIMIT
                ));
            }
        }

        if !ctx.findings.is_empty() {
            prompt.push_str(&format!(
                "\n### Prior Findings (showing top {} of {} by severity)\n",
                FINDINGS_PROMPT_LIMIT.min(ctx.findings.len()),
                ctx.findings.len()
            ));
            // Sort by severity (Critical→High→Medium→Low→Info) so truncation
            // preserves the most important findings rather than input order.
            let mut sorted_findings: Vec<_> = ctx.findings.iter().collect();
            sorted_findings.sort_by_key(|f| severity_rank(&f.severity));
            for f in sorted_findings.iter().take(FINDINGS_PROMPT_LIMIT) {
                prompt.push_str(&format!(
                    "- [{:?}] {} (CWE-{}) on {}\n",
                    f.severity, f.title, f.cwe_id, f.resource_id
                ));
            }
            if ctx.findings.len() > FINDINGS_PROMPT_LIMIT {
                prompt.push_str(&format!(
                    "... and {} more\n",
                    ctx.findings.len() - FINDINGS_PROMPT_LIMIT
                ));
            }
        }

        prompt.push_str(FINDINGS_FORMAT_INSTRUCTION);
        prompt
    }
}

#[async_trait]
impl Agent for InvestigationAgent {
    fn name(&self) -> &str {
        &self.card.name
    }

    fn role(&self) -> &str {
        &self.card.role
    }

    async fn execute(&self, ctx: &InvestigationContext) -> Result<AgentResult, AgentError> {
        let start = std::time::Instant::now();
        let system_prompt = self.build_system_prompt(ctx);
        let user_prompt = build_user_prompt(ctx);
        let tool_defs = self.tool_definitions();

        // Normalize model name for Copilot API compatibility
        let model = normalize_model(&self.card.model);

        // Build RustyClawd request
        let mut request = CreateMessageRequest::new(
            &model,
            vec![Message::user(&user_prompt)],
            self.card.max_tokens,
        );
        request.system = Some(system_prompt);
        request.temperature = Some(self.card.temperature);
        if !tool_defs.is_empty() {
            request.tools = Some(tool_defs);
        }

        // Clone tools Arc for the closure
        let tools = self.tools.clone();
        let agent_name = self.card.name.clone();

        // Use RustyClawd's tool loop — it handles the full ReAct cycle
        let response = self
            .client
            .execute_with_tools(request, |name, input| {
                let tools = tools.clone();
                let agent_name = agent_name.clone();
                async move {
                    let args: HashMap<String, serde_json::Value> = match input.as_object() {
                        Some(obj) => obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                        None => HashMap::new(),
                    };
                    let action = args
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default")
                        .to_string();

                    let params = ToolParams {
                        action,
                        args: args.clone(),
                    };

                    match tools.execute(&name, &params).await {
                        Ok(result) => {
                            let output = if result.output.len() > MAX_TOOL_OUTPUT_LEN {
                                let boundary = result.output[..MAX_TOOL_OUTPUT_LEN]
                                    .rfind(char::is_whitespace)
                                    .unwrap_or(MAX_TOOL_OUTPUT_LEN);
                                format!("{}...[truncated]", &result.output[..boundary])
                            } else {
                                result.output.clone()
                            };
                            tracing::info!(agent = %agent_name, tool = %name, "Tool call");
                            Ok(serde_json::json!(output))
                        }
                        Err(e) => {
                            tracing::warn!(agent = %agent_name, tool = %name, error = %e, "Tool error");
                            // Return error as successful tool result so agent can reason about it
                            Ok(serde_json::json!(format!("Error: tool {name} failed: {e}")))
                        }
                    }
                }
            })
            .await
            .map_err(|e| AgentError::LlmError(e.to_string()))?;

        let duration_ms = start.elapsed().as_millis() as u64;

        // Extract text from response content blocks
        let content = extract_text(&response.content);
        let findings = parse_findings(&content);
        let tokens_in = response.usage.input_tokens;
        let tokens_out = response.usage.output_tokens;

        tracing::info!(
            agent = %self.card.name,
            findings = findings.len(),
            tokens = tokens_in + tokens_out,
            duration_ms,
            "Agent complete"
        );

        // Estimate cost: claude-sonnet-4 at $3/$15 per M tokens (input/output)
        let cost_usd = (tokens_in as f64 * 3.0 + tokens_out as f64 * 15.0) / 1_000_000.0;

        Ok(AgentResult {
            agent_name: self.card.name.clone(),
            findings,
            confidence: 0.8,
            prompt_tokens: tokens_in,
            completion_tokens: tokens_out,
            cost_usd,
            duration_ms,
            model: response.model.clone(),
            status: AgentStatus::Success,
            reasoning: Some(content),
        })
    }
}

// ---------------------------------------------------------------------------
// Text extraction from content blocks
// ---------------------------------------------------------------------------

fn extract_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            parts.push(text.as_str());
        }
    }
    parts.join("\n")
}

// ---------------------------------------------------------------------------
// Prompt construction
// ---------------------------------------------------------------------------

fn build_user_prompt(ctx: &InvestigationContext) -> String {
    let mut prompt = String::from(
        "Investigate this Azure tenant for security weaknesses. \
         Use the available tools to query resources and gather evidence. \
         When done, output your findings as a JSON array.\n\n",
    );

    let sample_size = 50.min(ctx.resources.len());
    if sample_size > 0 {
        prompt.push_str("### Sample Resources with Properties\n```json\n");
        let sample: Vec<_> = ctx
            .resources
            .iter()
            .filter(|r| !r.properties.is_empty())
            .take(sample_size)
            .collect();
        if let Ok(json) = serde_json::to_string_pretty(&sample) {
            prompt.push_str(&json);
        }
        prompt.push_str("\n```\n");
    }

    if let Some(meta) = ctx.metadata.get("investigation_focus") {
        prompt.push_str(&format!("\n### Investigation Focus\n{meta}\n"));
    }

    prompt
}

const FINDINGS_FORMAT_INSTRUCTION: &str = r#"

## Output Format
Output findings as a JSON array: `[{"cwe_id":"CWE-XXX","title":"...","description":"...","severity":"Critical|High|Medium|Low","resource_id":"/subscriptions/.../id","resource_type":"Microsoft.Type/resource","evidence":"...","remediation":"...","confidence":0.85}]`
"#;

// ---------------------------------------------------------------------------
// Finding parser
// ---------------------------------------------------------------------------

fn parse_findings(content: &str) -> Vec<AgentFinding> {
    if let Some(findings) = extract_json_array(content) {
        return findings;
    }
    if let Ok(findings) = serde_json::from_str::<Vec<RawFinding>>(content) {
        return findings.into_iter().map(|f| f.into()).collect();
    }
    Vec::new()
}

fn extract_json_array(text: &str) -> Option<Vec<AgentFinding>> {
    // Try code blocks first
    if let Some(start) = text.find("```json") {
        let after = &text[start + 7..];
        if let Some(end) = after.find("```") {
            let json_str = after[..end].trim();
            if let Ok(findings) = serde_json::from_str::<Vec<RawFinding>>(json_str) {
                return Some(findings.into_iter().map(|f| f.into()).collect());
            }
        }
    }
    // Try bare JSON array
    if let Some(start) = text.find('[')
        && let Some(end) = text.rfind(']')
    {
        let json_str = &text[start..=end];
        if let Ok(findings) = serde_json::from_str::<Vec<RawFinding>>(json_str) {
            return Some(findings.into_iter().map(|f| f.into()).collect());
        }
    }
    None
}

#[derive(serde::Deserialize)]
struct RawFinding {
    cwe_id: String,
    title: String,
    description: String,
    severity: String,
    resource_id: String,
    #[serde(default)]
    resource_type: String,
    #[serde(default)]
    evidence: String,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default = "default_confidence")]
    confidence: f64,
}

fn default_confidence() -> f64 {
    0.7
}

impl From<RawFinding> for AgentFinding {
    fn from(f: RawFinding) -> Self {
        let severity = match f.severity.to_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Low,
        };
        AgentFinding {
            cwe_id: f.cwe_id,
            title: f.title,
            description: f.description,
            severity,
            resource_id: f.resource_id,
            resource_type: f.resource_type,
            evidence: f.evidence,
            remediation: f.remediation,
            confidence: f.confidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::InvestigationContext;

    #[test]
    fn test_parse_findings_json_block() {
        let content = r#"Here are findings:
```json
[{"cwe_id":"CWE-311","title":"No encryption","description":"Unencrypted","severity":"High","resource_id":"/sub/1","resource_type":"storage","evidence":"checked","confidence":0.9}]
```"#;
        let findings = parse_findings(content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-311");
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn test_parse_findings_bare_json() {
        let content = r#"[{"cwe_id":"CWE-89","title":"SQLi","description":"Bad","severity":"Critical","resource_id":"/r1"}]"#;
        let findings = parse_findings(content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn test_parse_findings_empty() {
        assert!(parse_findings("No findings").is_empty());
        assert!(parse_findings("[]").is_empty());
    }

    #[test]
    fn test_build_user_prompt() {
        let ctx = InvestigationContext::new("t1", "wf1");
        let prompt = build_user_prompt(&ctx);
        assert!(prompt.contains("Investigate"));
    }
}
