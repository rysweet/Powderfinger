//! pf-agent — Agent runtime for Powderfinger multiagent investigation system.
//!
//! Uses RustyClawd as the LLM backend. The `executor` module provides
//! `InvestigationAgent` which wraps RustyClawd's Client + execute_with_tools()
//! for the full ReAct tool loop.

pub mod azure_tool;
pub mod card;
pub mod context;
pub mod executor;
pub mod executor_helpers;
pub mod executor_parsing;
pub mod result;
pub mod tools;

use async_trait::async_trait;
use context::InvestigationContext;
use result::AgentResult;
use std::fmt;

/// Core agent trait — all investigation agents implement this.
#[async_trait]
pub trait Agent: Send + Sync + fmt::Debug {
    /// Agent's unique name (matches the .md file in agents/).
    fn name(&self) -> &str;

    /// Execute this agent against the given investigation context.
    async fn execute(&self, ctx: &InvestigationContext) -> Result<AgentResult, AgentError>;

    /// Agent's role description for workflow orchestration.
    fn role(&self) -> &str;
}

/// Errors from agent execution.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("LLM call failed: {0}")]
    LlmError(String),
    #[error("Tool execution failed: {tool} — {message}")]
    ToolError { tool: String, message: String },
    #[error("Context missing required field: {0}")]
    MissingContext(String),
    #[error("Agent timed out after {0}s")]
    Timeout(u64),
    #[error("Configuration error: {0}")]
    Config(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_error_display() {
        let e = AgentError::LlmError("rate limited".into());
        assert!(e.to_string().contains("rate limited"));
    }

    #[test]
    fn test_tool_error_display() {
        let e = AgentError::ToolError {
            tool: "AzureTool".into(),
            message: "auth failed".into(),
        };
        assert!(e.to_string().contains("AzureTool"));
    }
}
