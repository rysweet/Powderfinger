//! Pure string transformations that build the terrain/scanner/fixture snippets
//! and insert them into existing files at the right anchor.
//!
//! Keeping these as pure functions makes them trivially unit-testable.

use crate::{ResourceSpec, Severity};

/// Strip the "CWE-" prefix and return the numeric portion, e.g. "94".
fn num(cwe_id: &str) -> &str {
    cwe_id.strip_prefix("CWE-").unwrap_or(cwe_id)
}

/// Build the body of the new terrain `fn cwe_NNN() -> TerrainRule { ... }`.
pub fn terrain_fn(cwe_id: &str, res: &ResourceSpec, description: &str) -> String {
    let n = num(cwe_id);
    let fn_name = format!("cwe_{n}");
    let rg_slug = format!("cwe{n}");
    let res_name = format!("{}-cwe{n}", res.short);
    let desc_escaped = description.replace('"', "\\\"");
    format!(
        "\nfn {fn_name}() -> TerrainRule {{\n\
         \x20   TerrainRule {{\n\
         \x20       cwe_id: \"{cwe_id}\".into(),\n\
         \x20       description: \"{desc_escaped}\".into(),\n\
         \x20       resources: vec![\n\
         \x20           rg(\"{rg_slug}\"),\n\
         \x20           res(\n\
         \x20               AzureResourceType::{variant},\n\
         \x20               \"{res_name}\",\n\
         \x20               &[\"rg-{n}\"],\n\
         \x20               vec![],\n\
         \x20               vec![mc(\n\
         \x20                   \"todo_misconfig\",\n\
         \x20                   \"TODO: describe weakness ({cwe_id})\",\n\
         \x20                   \"todo_property\",\n\
         \x20                   serde_json::json!(\"TODO_weak_value\"),\n\
         \x20                   serde_json::json!(\"TODO_secure_value\"),\n\
         \x20                   \"{cwe_id}\",\n\
         \x20               )],\n\
         \x20           ),\n\
         \x20       ],\n\
         \x20       misconfig_descriptions: vec![\"TODO: describe misconfiguration for {cwe_id}\".into()],\n\
         \x20   }}\n\
         }}\n",
        variant = res.rust_variant,
    )
}

/// Insert a new match arm + fn into an existing terrain `ext*.rs` file.
///
/// Anchor: the literal `        _ => None,` line inside the top-level
/// `rule_for_cwe` match. We insert the new arm immediately above it and append
/// the new function at EOF.
pub fn insert_terrain_rule(
    original: &str,
    cwe_id: &str,
    res: &ResourceSpec,
    description: &str,
) -> String {
    let n = num(cwe_id);
    let arm = format!("        \"{cwe_id}\" => Some(cwe_{n}()),\n");
    let anchor = "        _ => None,\n";
    let mut out = if let Some(pos) = original.find(anchor) {
        let mut s = String::with_capacity(original.len() + arm.len() + 400);
        s.push_str(&original[..pos]);
        s.push_str(&arm);
        s.push_str(&original[pos..]);
        s
    } else {
        original.to_string()
    };
    // Ensure EOF newline, then append fn.
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&terrain_fn(cwe_id, res, description));
    out
}

/// Append a `"CWE-NNN",` token to the `supported_cwes()` vec in rules/mod.rs.
///
/// Anchor: the closing `]\n}` of the function. We insert the new id just before.
pub fn insert_supported_cwe(original: &str, cwe_id: &str) -> String {
    // Already registered.
    if original.contains(&format!("\"{cwe_id}\"")) {
        return original.to_string();
    }
    let needle = "pub fn supported_cwes() -> Vec<&'static str> {";
    let Some(start) = original.find(needle) else {
        return original.to_string();
    };
    // Find the first standalone "]\n}" after start.
    let rest = &original[start..];
    let Some(rel_end) = rest.find("\n    ]\n}") else {
        return original.to_string();
    };
    let end = start + rel_end;
    let insertion = format!("        \"{cwe_id}\",\n");
    let mut out = String::with_capacity(original.len() + insertion.len());
    out.push_str(&original[..end]);
    out.push('\n');
    out.push_str(insertion.trim_end_matches('\n'));
    out.push_str(&original[end..]);
    out
}

/// Build the `ScanRule { ... }` struct literal.
pub fn scanner_rule(
    cwe_id: &str,
    res: &ResourceSpec,
    severity: Severity,
    description: &str,
) -> String {
    let desc_escaped = description.replace('"', "\\\"");
    format!(
        "        ScanRule {{\n\
         \x20           cwe_id: \"{cwe_id}\",\n\
         \x20           resource_type_patterns: &[\"{pat}\"],\n\
         \x20           check: PropertyCheck::Equals {{\n\
         \x20               key: \"todo_property\".into(),\n\
         \x20               expected: serde_json::Value::String(\"TODO_secure_value\".into()),\n\
         \x20           }},\n\
         \x20           severity: Severity::{sev},\n\
         \x20           title: \"{cwe_id}: {desc_escaped}\",\n\
         \x20           description: \"{desc_escaped}\",\n\
         \x20           remediation: Some(\n\
         \x20               \"TODO: add remediation guidance for {cwe_id}.\",\n\
         \x20           ),\n\
         \x20       }},\n",
        pat = res.scanner_pattern,
        sev = severity.as_rust(),
    )
}

/// Insert a new `ScanRule` into an existing `scanner_rules_gap*.rs`.
///
/// Anchor: the trailing `    ]\n}` that closes the `vec![ ... ]` literal.
pub fn insert_scanner_rule(
    original: &str,
    cwe_id: &str,
    res: &ResourceSpec,
    severity: Severity,
    description: &str,
) -> String {
    let rule = scanner_rule(cwe_id, res, severity, description);
    let anchor = "    ]\n}";
    if let Some(pos) = original.rfind(anchor) {
        let mut out = String::with_capacity(original.len() + rule.len());
        out.push_str(&original[..pos]);
        out.push_str(&rule);
        out.push_str(&original[pos..]);
        out
    } else {
        original.to_string()
    }
}

/// Minimal JSON fixture stub for a CWE scan.
pub fn fixture_stub(cwe_id: &str, res: &ResourceSpec, positive: bool) -> String {
    let kind = if positive { "vulnerable" } else { "hardened" };
    let value = if positive {
        "TODO_weak_value"
    } else {
        "TODO_secure_value"
    };
    format!(
        "{{\n\
         \x20 \"cwe_id\": \"{cwe_id}\",\n\
         \x20 \"scenario\": \"{kind}\",\n\
         \x20 \"resource_type\": \"{pat}\",\n\
         \x20 \"resource_id\": \"/subscriptions/TODO/resourceGroups/rg-scaffold/providers/Microsoft.Example/{pat}/example\",\n\
         \x20 \"properties\": {{\n\
         \x20   \"todo_property\": \"{value}\"\n\
         \x20 }}\n\
         }}\n",
        pat = res.scanner_pattern,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::resolve_resource;

    #[test]
    fn terrain_fn_includes_cwe_id_and_variant() {
        let res = resolve_resource("web_app").unwrap();
        let s = terrain_fn("CWE-94", &res, "Code injection");
        assert!(s.contains("fn cwe_94()"));
        assert!(s.contains("\"CWE-94\""));
        assert!(s.contains("AzureResourceType::WebApp"));
        assert!(s.contains("\"app-cwe94\""));
    }

    #[test]
    fn scanner_rule_uses_snake_pattern() {
        let res = resolve_resource("storage_account").unwrap();
        let s = scanner_rule("CWE-777", &res, Severity::High, "demo");
        assert!(s.contains("resource_type_patterns: &[\"storage_account\"]"));
        assert!(s.contains("severity: Severity::High"));
    }

    #[test]
    fn insert_terrain_rule_inserts_arm_and_fn() {
        let src = "pub fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {\n\
                   \x20   match cwe_id {\n\
                   \x20       \"CWE-1\" => Some(cwe_1()),\n\
                   \x20       _ => None,\n\
                   \x20   }\n}\nfn cwe_1() -> TerrainRule { todo!() }\n";
        let res = resolve_resource("web_app").unwrap();
        let out = insert_terrain_rule(src, "CWE-94", &res, "d");
        assert!(out.contains("\"CWE-94\" => Some(cwe_94())"));
        assert!(out.contains("fn cwe_94()"));
        // Original arm preserved.
        assert!(out.contains("\"CWE-1\" => Some(cwe_1())"));
    }

    #[test]
    fn insert_supported_cwe_adds_before_close() {
        let src = "pub fn supported_cwes() -> Vec<&'static str> {\n\
                   \x20   vec![\n\
                   \x20       \"CWE-1\",\n\
                   \x20   ]\n}\n";
        let out = insert_supported_cwe(src, "CWE-99");
        assert!(out.contains("\"CWE-1\""));
        assert!(out.contains("\"CWE-99\""));
    }

    #[test]
    fn insert_scanner_rule_inserts_before_close() {
        let src = "pub fn gap9_rules() -> Vec<ScanRule> {\n\
                   \x20   vec![\n\
                   \x20       ScanRule { cwe_id: \"CWE-1\" },\n\
                   \x20   ]\n}\n";
        let res = resolve_resource("web_app").unwrap();
        let out = insert_scanner_rule(src, "CWE-94", &res, Severity::Medium, "d");
        assert!(out.contains("\"CWE-1\""));
        assert!(out.contains("\"CWE-94\""));
    }
}
