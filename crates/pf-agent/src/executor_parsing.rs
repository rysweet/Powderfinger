//! Prompt construction and finding parsing helpers for [`InvestigationAgent`].
//!
//! Split out of `executor.rs` to keep modules under the 400-line workspace
//! cap. Pure functions only — no I/O, no async.

use crate::context::InvestigationContext;
use crate::result::AgentFinding;
use pf_types::weakness::Severity;
use rustyclawd_core::client::types::ContentBlock;

pub(crate) fn extract_text(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            parts.push(text.as_str());
        }
    }
    parts.join("\n")
}

pub(crate) fn build_user_prompt(ctx: &InvestigationContext) -> String {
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

pub(crate) const FINDINGS_FORMAT_INSTRUCTION: &str = r#"

## Output Format
Output findings as a JSON array: `[{"cwe_id":"CWE-XXX","title":"...","description":"...","severity":"Critical|High|Medium|Low","resource_id":"/subscriptions/.../id","resource_type":"Microsoft.Type/resource","evidence":"...","remediation":"...","confidence":0.85}]`
"#;

pub(crate) fn parse_findings(content: &str) -> Vec<AgentFinding> {
    if let Some(findings) = extract_json_array(content) {
        return findings;
    }
    if let Ok(findings) = serde_json::from_str::<Vec<RawFinding>>(content) {
        return findings.into_iter().map(|f| f.into()).collect();
    }
    Vec::new()
}

fn extract_json_array(text: &str) -> Option<Vec<AgentFinding>> {
    if let Some(start) = text.find("```json") {
        let after = &text[start + 7..];
        if let Some(end) = after.find("```") {
            let json_str = after[..end].trim();
            if let Ok(findings) = serde_json::from_str::<Vec<RawFinding>>(json_str) {
                return Some(findings.into_iter().map(|f| f.into()).collect());
            }
        }
    }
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

    #[test]
    fn test_findings_format_instruction_contains_schema() {
        assert!(FINDINGS_FORMAT_INSTRUCTION.contains("cwe_id"));
        assert!(FINDINGS_FORMAT_INSTRUCTION.contains("severity"));
    }
}
