//! Parsing helpers for plan-time validation.
//!
//! Parses `terraform plan -json` output and HCL text to extract
//! planned resource information.

use std::collections::HashMap;
use std::io::Write;
use std::process::Command;
use std::time::Duration;

use pf_catalog::CatalogEntry;
use tracing::info;

use crate::cmd_timeout::output_with_timeout;
use crate::plan_analysis::PlannedResource;

/// Timeout for terraform init (downloads providers).
const TF_INIT_TIMEOUT: Duration = Duration::from_secs(180);
/// Timeout for terraform plan.
const TF_PLAN_TIMEOUT: Duration = Duration::from_secs(120);
/// Short timeout for `terraform --version`.
const TF_VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Run `terraform plan -json` in a temp directory with the entry's template files.
pub(crate) fn run_terraform_plan(entry: &CatalogEntry) -> Option<Vec<PlannedResource>> {
    if !terraform_available() {
        return None;
    }

    let dir = tempfile::tempdir().ok()?;
    write_template_files(dir.path(), entry).ok()?;

    let mut init_cmd = Command::new("terraform");
    init_cmd
        .args(["init", "-backend=false", "-no-color"])
        .current_dir(dir.path());
    let init = output_with_timeout(init_cmd, TF_INIT_TIMEOUT).ok()?;

    if !init.status.success() {
        let stderr = String::from_utf8_lossy(&init.stderr);
        info!("terraform init failed during plan analysis: {stderr}");
        return None;
    }

    let mut plan_cmd = Command::new("terraform");
    plan_cmd
        .args(["plan", "-json", "-no-color", "-input=false"])
        .current_dir(dir.path());
    let plan = output_with_timeout(plan_cmd, TF_PLAN_TIMEOUT).ok()?;

    let stdout = String::from_utf8_lossy(&plan.stdout);
    Some(parse_plan_json(&stdout))
}

fn terraform_available() -> bool {
    let mut cmd = Command::new("terraform");
    cmd.arg("--version");
    output_with_timeout(cmd, TF_VERSION_TIMEOUT).is_ok_and(|o| o.status.success())
}

fn write_template_files(dir: &std::path::Path, entry: &CatalogEntry) -> std::io::Result<()> {
    let write = |name: &str, content: &str| -> std::io::Result<()> {
        if !content.is_empty() {
            let mut f = std::fs::File::create(dir.join(name))?;
            f.write_all(content.as_bytes())?;
        }
        Ok(())
    };
    write("main.tf", &entry.template.main_tf)?;
    write("variables.tf", &entry.template.variables_tf)?;
    write("outputs.tf", &entry.template.outputs_tf)?;
    write("providers.tf", &entry.template.providers_tf)?;
    Ok(())
}

/// Parse terraform plan -json output (newline-delimited JSON).
pub(crate) fn parse_plan_json(output: &str) -> Vec<PlannedResource> {
    let mut resources = Vec::new();

    for line in output.lines() {
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };

        if let Some(planned) = obj.get("planned_values") {
            extract_from_planned_values(planned, &mut resources);
        }

        if let Some(changes) = obj.get("resource_changes")
            && let Some(arr) = changes.as_array()
        {
            for change in arr {
                if let Some(r) = extract_resource_change(change) {
                    resources.push(r);
                }
            }
        }

        if obj.get("type").and_then(|t| t.as_str()) == Some("planned_change")
            && let Some(change) = obj.get("change")
            && let Some(resource) = change.get("resource")
        {
            let rtype = resource
                .get("resource_type")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let name = resource
                .get("resource_name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if !rtype.is_empty() {
                resources.push(PlannedResource {
                    resource_type: rtype.to_string(),
                    name: name.to_string(),
                    attributes: HashMap::new(),
                });
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    resources.retain(|r| seen.insert((r.resource_type.clone(), r.name.clone())));
    resources
}

fn extract_from_planned_values(planned: &serde_json::Value, out: &mut Vec<PlannedResource>) {
    if let Some(root) = planned.get("root_module")
        && let Some(resources) = root.get("resources")
        && let Some(arr) = resources.as_array()
    {
        for r in arr {
            if let Some(pr) = extract_planned_resource(r) {
                out.push(pr);
            }
        }
    }
}

fn extract_planned_resource(value: &serde_json::Value) -> Option<PlannedResource> {
    let rtype = value.get("type")?.as_str()?;
    let name = value
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let attrs = value
        .get("values")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    Some(PlannedResource {
        resource_type: rtype.to_string(),
        name: name.to_string(),
        attributes: attrs,
    })
}

fn extract_resource_change(change: &serde_json::Value) -> Option<PlannedResource> {
    let rtype = change.get("type")?.as_str()?;
    let name = change
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let attrs = change
        .get("change")
        .and_then(|c| c.get("after"))
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    Some(PlannedResource {
        resource_type: rtype.to_string(),
        name: name.to_string(),
        attributes: attrs,
    })
}

/// Fallback: extract resource types from HCL text via structural parsing.
pub(crate) fn parse_hcl_resources(hcl: &str) -> Vec<PlannedResource> {
    let mut resources = Vec::new();
    let mut chars = hcl.char_indices().peekable();

    while let Some((i, _)) = chars.peek() {
        let remaining = &hcl[*i..];
        if let Some(after_kw) = remaining.strip_prefix("resource")
            && let Some((rtype, rname, attrs)) = parse_resource_block(after_kw)
        {
            resources.push(PlannedResource {
                resource_type: rtype,
                name: rname,
                attributes: attrs,
            });
        }
        chars.next();
    }

    resources
}

fn parse_resource_block(
    text: &str,
) -> Option<(String, String, HashMap<String, serde_json::Value>)> {
    let text = text.trim_start();
    if !text.starts_with('"') {
        return None;
    }
    let rtype = extract_quoted(&text[1..])?;
    let after_type = &text[rtype.len() + 2..].trim_start();
    if !after_type.starts_with('"') {
        return None;
    }
    let rname = extract_quoted(&after_type[1..])?;
    let after_name = &after_type[rname.len() + 2..];
    let attrs = extract_simple_attrs(after_name);
    Some((rtype, rname, attrs))
}

fn extract_quoted(s: &str) -> Option<String> {
    let end = s.find('"')?;
    Some(s[..end].to_string())
}

fn extract_simple_attrs(text: &str) -> HashMap<String, serde_json::Value> {
    let mut attrs = HashMap::new();
    let brace_start = match text.find('{') {
        Some(i) => i,
        None => return attrs,
    };
    let body = &text[brace_start + 1..];

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed == "}" {
            break;
        }
        if let Some((key, value)) = parse_attr_line(trimmed) {
            attrs.insert(key, value);
        }
    }
    attrs
}

fn parse_attr_line(line: &str) -> Option<(String, serde_json::Value)> {
    let eq_pos = line.find('=')?;
    let key = line[..eq_pos].trim().to_string();
    if key.is_empty() || key.starts_with('#') || key.starts_with("//") {
        return None;
    }
    let val_str = line[eq_pos + 1..].trim();

    let value = if let Some(after_quote) = val_str.strip_prefix('"') {
        let inner = extract_quoted(after_quote)?;
        serde_json::Value::String(inner)
    } else if val_str == "true" {
        serde_json::Value::Bool(true)
    } else if val_str == "false" {
        serde_json::Value::Bool(false)
    } else if let Ok(n) = val_str.parse::<i64>() {
        serde_json::Value::Number(n.into())
    } else {
        serde_json::Value::String(val_str.to_string())
    };

    Some((key, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hcl_fallback_extracts_resources() {
        let hcl = r#"
resource "azurerm_resource_group" "killchain" {
  name     = "rg-test"
  location = "eastus"
}

resource "azurerm_key_vault" "vulnerable" {
  name                = "kv-test"
  soft_delete_enabled = false
}
"#;
        let resources = parse_hcl_resources(hcl);
        assert_eq!(resources.len(), 2);
        assert_eq!(resources[0].resource_type, "azurerm_resource_group");
        assert_eq!(resources[0].name, "killchain");
        assert_eq!(resources[1].resource_type, "azurerm_key_vault");
    }

    #[test]
    fn test_hcl_fallback_extracts_attributes() {
        let hcl = r#"
resource "azurerm_key_vault" "kv" {
  name     = "my-vault"
  enabled  = false
  sku_name = "standard"
}
"#;
        let resources = parse_hcl_resources(hcl);
        assert_eq!(resources.len(), 1);
        assert_eq!(
            resources[0].attributes.get("name"),
            Some(&serde_json::Value::String("my-vault".into()))
        );
        assert_eq!(
            resources[0].attributes.get("enabled"),
            Some(&serde_json::Value::Bool(false))
        );
    }

    #[test]
    fn test_hcl_empty_template() {
        let resources = parse_hcl_resources("");
        assert!(resources.is_empty());
    }

    #[test]
    fn test_parse_plan_json_planned_values() {
        let json = serde_json::json!({
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "type": "azurerm_resource_group",
                            "name": "rg",
                            "values": { "name": "my-rg", "location": "eastus" }
                        },
                        {
                            "type": "azurerm_key_vault",
                            "name": "kv",
                            "values": { "name": "my-kv" }
                        }
                    ]
                }
            }
        });
        let line = serde_json::to_string(&json).unwrap();
        let resources = parse_plan_json(&line);
        assert_eq!(resources.len(), 2);
        assert_eq!(resources[0].resource_type, "azurerm_resource_group");
    }

    #[test]
    fn test_parse_plan_json_resource_changes() {
        let json = serde_json::json!({
            "resource_changes": [
                {
                    "type": "azurerm_storage_account",
                    "name": "sa",
                    "change": {
                        "after": { "account_tier": "Standard" }
                    }
                }
            ]
        });
        let line = serde_json::to_string(&json).unwrap();
        let resources = parse_plan_json(&line);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].resource_type, "azurerm_storage_account");
    }
}
