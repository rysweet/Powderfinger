//! Prompt construction and finding parsing helpers for [`InvestigationAgent`].
//!
//! Split out of `executor.rs` to keep modules under the 400-line workspace
//! cap. Mostly pure functions — logging is used to surface truncation and
//! malformed-output diagnostics.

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
    let mut prompt = String::from(pf_prompts::must_load("investigation-user-prompt"));

    let sample_size = 50.min(ctx.resources.len());
    if sample_size > 0 {
        prompt.push_str("### Sample Resources with Properties\n```json\n");
        let sample: Vec<_> = ctx
            .resources
            .iter()
            .filter(|r| !r.properties.is_empty())
            .take(sample_size)
            .collect();
        let total_with_props = ctx
            .resources
            .iter()
            .filter(|r| !r.properties.is_empty())
            .count();
        if total_with_props > sample_size {
            tracing::info!(
                total = total_with_props,
                included = sample_size,
                "Resource sample truncated in LLM prompt"
            );
        }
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

/// Output-format instructions appended to the system prompt so the LLM
/// emits findings in our canonical JSON shape. Loaded from
/// `prompts/findings-output-schema.md` at compile time.
pub(crate) fn findings_format_instruction() -> &'static str {
    pf_prompts::must_load("findings-output-schema")
}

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
            "low" => Severity::Low,
            other => {
                tracing::warn!(
                    severity = other,
                    cwe_id = %f.cwe_id,
                    "Unknown severity from LLM output, defaulting to Low"
                );
                Severity::Low
            }
        };
        let confidence = if f.confidence.is_finite() {
            f.confidence.clamp(0.0, 1.0)
        } else {
            tracing::warn!(
                cwe_id = %f.cwe_id,
                raw_confidence = %f.confidence,
                "Non-finite confidence from LLM output, defaulting to 0.7"
            );
            0.7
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
            confidence,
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
        let s = findings_format_instruction();
        assert!(s.contains("cwe_id"));
        assert!(s.contains("severity"));
    }

    #[test]
    fn test_unknown_severity_defaults_to_low() {
        let content = r#"[{"cwe_id":"CWE-1","title":"T","description":"D","severity":"banana","resource_id":"/r"}]"#;
        let findings = parse_findings(content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn test_confidence_clamped_to_valid_range() {
        let raw = RawFinding {
            cwe_id: "CWE-1".into(),
            title: "T".into(),
            description: "D".into(),
            severity: "High".into(),
            resource_id: "/r".into(),
            resource_type: String::new(),
            evidence: String::new(),
            remediation: None,
            confidence: 1.5,
        };
        let finding: AgentFinding = raw.into();
        assert!((finding.confidence - 1.0).abs() < f64::EPSILON);

        let raw2 = RawFinding {
            cwe_id: "CWE-2".into(),
            title: "T".into(),
            description: "D".into(),
            severity: "Low".into(),
            resource_id: "/r".into(),
            resource_type: String::new(),
            evidence: String::new(),
            remediation: None,
            confidence: -0.5,
        };
        let finding2: AgentFinding = raw2.into();
        assert!(finding2.confidence.abs() < f64::EPSILON);
    }

    #[test]
    fn test_nan_confidence_defaults() {
        let raw = RawFinding {
            cwe_id: "CWE-1".into(),
            title: "T".into(),
            description: "D".into(),
            severity: "High".into(),
            resource_id: "/r".into(),
            resource_type: String::new(),
            evidence: String::new(),
            remediation: None,
            confidence: f64::NAN,
        };
        let finding: AgentFinding = raw.into();
        assert!((finding.confidence - 0.7).abs() < f64::EPSILON);
    }

    #[test]
    fn test_infinity_confidence_defaults() {
        let raw = RawFinding {
            cwe_id: "CWE-1".into(),
            title: "T".into(),
            description: "D".into(),
            severity: "High".into(),
            resource_id: "/r".into(),
            resource_type: String::new(),
            evidence: String::new(),
            remediation: None,
            confidence: f64::INFINITY,
        };
        let finding: AgentFinding = raw.into();
        assert!((finding.confidence - 0.7).abs() < f64::EPSILON);
    }
}
