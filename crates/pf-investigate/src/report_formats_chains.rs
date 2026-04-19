//! Chain-aware extensions to SARIF / HTML outputs.
//!
//! These helpers layer a "Detected Killchains" section on top of the base
//! SARIF and HTML reports produced by [`crate::report_formats`] without
//! disturbing any existing callers or on-disk schemas.

use crate::chain_detector::ChainMatch;
use crate::report_formats::{build_sarif_log, to_html};
use pf_agent::context::Finding;

/// Pretty-printed SARIF JSON that includes a Detected Killchains section via
/// `runs[0].properties.killchains`.
pub fn to_sarif_string_with_chains(findings: &[Finding], chains: &[ChainMatch]) -> String {
    let mut value =
        serde_json::to_value(build_sarif_log(findings)).unwrap_or(serde_json::json!({}));
    if let Some(runs) = value.get_mut("runs").and_then(|r| r.as_array_mut())
        && let Some(first) = runs.first_mut().and_then(|v| v.as_object_mut())
    {
        first.insert(
            "properties".into(),
            serde_json::json!({ "killchains": chains_json(chains) }),
        );
    }
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
}

/// Raw SARIF `serde_json::Value` including the killchains property.
pub fn to_sarif_with_chains(findings: &[Finding], chains: &[ChainMatch]) -> serde_json::Value {
    let s = to_sarif_string_with_chains(findings, chains);
    serde_json::from_str(&s).unwrap_or_else(|_| serde_json::json!({}))
}

fn chains_json(chains: &[ChainMatch]) -> Vec<serde_json::Value> {
    chains
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.signature_id,
                "name": c.signature_name,
                "completeness": c.completeness,
                "full": c.full,
                "matchedCwes": c.matched_cwes,
                "matchedFindingIds": c.matched_finding_ids,
            })
        })
        .collect()
}

/// HTML report that also renders a "Detected Killchains" section before the
/// per-resource findings listing.
pub fn to_html_with_chains(findings: &[Finding], chains: &[ChainMatch]) -> String {
    let base = to_html(findings);
    if chains.is_empty() {
        return base;
    }
    let mut section = String::with_capacity(256 + chains.len() * 256);
    section.push_str("<section><h2>Detected Killchains</h2><ul class=\"findings\">");
    for c in chains {
        let pct = (c.completeness * 100.0).round() as i64;
        let badge = if c.full { "sev-critical" } else { "sev-medium" };
        let total = if c.completeness > 0.0 {
            ((c.matched_cwes.len() as f64) / c.completeness).round() as usize
        } else {
            c.matched_cwes.len()
        };
        section.push_str(&format!("<li class=\"{badge}\">"));
        section.push_str(&format!(
            "<div class=\"hdr\"><span class=\"badge {badge}\">{pct}%</span> \
             <strong>{}</strong> <span class=\"cwe\">{}</span></div>",
            escape(&c.signature_name),
            escape(&c.signature_id),
        ));
        section.push_str(&format!(
            "<p class=\"desc\">Matched {}/{} steps: {}</p>",
            c.matched_cwes.len(),
            total,
            escape(&c.matched_cwes.join(" → ")),
        ));
        if !c.matched_finding_ids.is_empty() {
            section.push_str(&format!(
                "<p class=\"rem\"><em>Finding chain:</em> {}</p>",
                escape(&c.matched_finding_ids.join(" → ")),
            ));
        }
        section.push_str("</li>");
    }
    section.push_str("</ul></section>");

    if let Some(pos) = base.find("<section><h2>Findings by Resource</h2>") {
        let mut out = String::with_capacity(base.len() + section.len());
        out.push_str(&base[..pos]);
        out.push_str(&section);
        out.push_str(&base[pos..]);
        out
    } else {
        base
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_detector::{builtin_signatures, detect_chains};
    use pf_types::weakness::Severity;

    fn f(id: &str, cwe: &str) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: cwe.into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::High,
            resource_id: "/r/1".into(),
            resource_type: "azurerm_x".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
            agent_name: "t".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    fn sample_chains() -> (Vec<Finding>, Vec<ChainMatch>) {
        let findings = vec![f("1", "CWE-287"), f("2", "CWE-639"), f("3", "CWE-200")];
        let chains = detect_chains(&findings, &builtin_signatures());
        (findings, chains)
    }

    #[test]
    fn sarif_contains_killchains_property() {
        let (findings, chains) = sample_chains();
        let s = to_sarif_string_with_chains(&findings, &chains);
        assert!(s.contains("killchains"));
        assert!(s.contains("auth-bypass"));
    }

    #[test]
    fn html_injects_killchain_section() {
        let (findings, chains) = sample_chains();
        let html = to_html_with_chains(&findings, &chains);
        assert!(html.contains("Detected Killchains"));
        assert!(html.contains("Auth Bypass"));
        // Ensure injection happened before the findings-by-resource section.
        let a = html.find("Detected Killchains").unwrap();
        let b = html.find("Findings by Resource").unwrap();
        assert!(a < b);
    }

    #[test]
    fn html_unchanged_when_no_chains() {
        let findings = vec![f("x", "CWE-79")];
        let html = to_html_with_chains(&findings, &[]);
        assert!(!html.contains("Detected Killchains"));
    }
}
