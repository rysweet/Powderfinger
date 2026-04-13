//! HCL text builder for generating valid Terraform configurations.
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write};

/// A single HCL block (resource, data, variable, output, provider, terraform, or nested).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HclBlock {
    pub block_type: String,
    pub labels: Vec<String>,
    pub attributes: Vec<(String, HclValue)>,
    pub nested_blocks: Vec<HclBlock>,
    pub comments: Vec<String>,
}

/// Values that can appear on the right-hand side of an HCL attribute.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum HclValue {
    /// A quoted string: `"value"`
    String(String),
    /// A number literal
    Number(f64),
    /// An integer literal
    Int(i64),
    /// A boolean literal
    Bool(bool),
    /// A raw/unquoted reference: `azurerm_resource_group.rg.name`
    Reference(String),
    /// A quoted string that preserves Terraform interpolation: `"https://${resource.name}"`
    Interpolated(String),
    /// A list of values: `["a", "b"]`
    List(Vec<HclValue>),
    /// A map of key-value pairs: `{ key = "value" }`
    Map(Vec<(String, HclValue)>),
}

impl HclBlock {
    /// Create a `resource "type" "name" { ... }` block.
    pub fn resource(resource_type: &str, name: &str) -> Self {
        Self {
            block_type: "resource".into(),
            labels: vec![resource_type.into(), name.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a `data "type" "name" { ... }` block.
    pub fn data(data_type: &str, name: &str) -> Self {
        Self {
            block_type: "data".into(),
            labels: vec![data_type.into(), name.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a `variable "name" { ... }` block.
    pub fn variable(name: &str) -> Self {
        Self {
            block_type: "variable".into(),
            labels: vec![name.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create an `output "name" { ... }` block.
    pub fn output(name: &str) -> Self {
        Self {
            block_type: "output".into(),
            labels: vec![name.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a `provider "name" { ... }` block.
    pub fn provider(name: &str) -> Self {
        Self {
            block_type: "provider".into(),
            labels: vec![name.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a `terraform { ... }` block.
    pub fn terraform() -> Self {
        Self {
            block_type: "terraform".into(),
            labels: Vec::new(),
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a nested block with no labels (e.g., `features { }`, `access_policy { }`).
    pub fn nested(block_type: &str) -> Self {
        Self {
            block_type: block_type.into(),
            labels: Vec::new(),
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Create a nested block with a label (e.g., `backend "azurerm" { }`).
    pub fn nested_with_label(block_type: &str, label: &str) -> Self {
        Self {
            block_type: block_type.into(),
            labels: vec![label.into()],
            attributes: Vec::new(),
            nested_blocks: Vec::new(),
            comments: Vec::new(),
        }
    }

    /// Add a string attribute.
    pub fn attr_str(mut self, key: &str, value: &str) -> Self {
        self.attributes
            .push((key.into(), HclValue::String(value.into())));
        self
    }

    /// Add a raw/reference attribute (no quotes).
    pub fn attr_ref(mut self, key: &str, reference: &str) -> Self {
        self.attributes
            .push((key.into(), HclValue::Reference(reference.into())));
        self
    }

    /// Add a Terraform-interpolated string attribute (preserves `${}`).
    pub fn attr_interpolated(mut self, key: &str, value: &str) -> Self {
        self.attributes
            .push((key.into(), HclValue::Interpolated(value.into())));
        self
    }

    /// Add a boolean attribute.
    pub fn attr_bool(mut self, key: &str, value: bool) -> Self {
        self.attributes.push((key.into(), HclValue::Bool(value)));
        self
    }

    /// Add an integer attribute.
    pub fn attr_int(mut self, key: &str, value: i64) -> Self {
        self.attributes.push((key.into(), HclValue::Int(value)));
        self
    }

    /// Add a number attribute.
    pub fn attr_num(mut self, key: &str, value: f64) -> Self {
        self.attributes.push((key.into(), HclValue::Number(value)));
        self
    }

    /// Add a list-of-strings attribute.
    pub fn attr_str_list(mut self, key: &str, values: &[&str]) -> Self {
        let list = values
            .iter()
            .map(|v| HclValue::String((*v).into()))
            .collect();
        self.attributes.push((key.into(), HclValue::List(list)));
        self
    }

    /// Add a map attribute.
    pub fn attr_map(mut self, key: &str, entries: Vec<(&str, &str)>) -> Self {
        let map = entries
            .into_iter()
            .map(|(k, v)| (k.into(), HclValue::String(v.into())))
            .collect();
        self.attributes.push((key.into(), HclValue::Map(map)));
        self
    }

    /// Add a generic HclValue attribute.
    pub fn attr(mut self, key: &str, value: HclValue) -> Self {
        self.attributes.push((key.into(), value));
        self
    }

    /// Add a nested block.
    pub fn block(mut self, nested: HclBlock) -> Self {
        self.nested_blocks.push(nested);
        self
    }

    /// Add a comment line.
    pub fn comment(mut self, text: &str) -> Self {
        self.comments.push(text.into());
        self
    }

    /// Render this block to valid HCL text.
    pub fn render(&self) -> String {
        let mut buf = String::new();
        self.render_to(&mut buf, 0)
            .expect("fmt::Write to String is infallible");
        buf
    }

    fn render_to(&self, buf: &mut String, indent: usize) -> fmt::Result {
        let pad = "  ".repeat(indent);
        for comment in &self.comments {
            writeln!(buf, "{pad}# {comment}")?;
        }
        write!(buf, "{pad}{}", self.block_type)?;
        for label in &self.labels {
            write!(buf, " \"{}\"", sanitize_hcl_label(label))?;
        }
        writeln!(buf, " {{")?;
        let inner_pad = "  ".repeat(indent + 1);
        for (key, value) in &self.attributes {
            writeln!(
                buf,
                "{inner_pad}{key} = {}",
                render_value(value, indent + 1)?
            )?;
        }
        if !self.attributes.is_empty() && !self.nested_blocks.is_empty() {
            writeln!(buf)?;
        }
        for (i, nested) in self.nested_blocks.iter().enumerate() {
            nested.render_to(buf, indent + 1)?;
            if i < self.nested_blocks.len() - 1 {
                writeln!(buf)?;
            }
        }
        writeln!(buf, "{pad}}}")?;
        Ok(())
    }
}

fn render_value(value: &HclValue, indent: usize) -> Result<String, fmt::Error> {
    match value {
        HclValue::String(s) => Ok(format!("\"{}\"", escape_hcl_string(s))),
        HclValue::Number(n) => Ok(format!("{n}")),
        HclValue::Int(n) => Ok(format!("{n}")),
        HclValue::Bool(b) => Ok(format!("{b}")),
        HclValue::Reference(r) => Ok(sanitize_hcl_reference(r)),
        HclValue::Interpolated(s) => {
            let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
            Ok(format!("\"{escaped}\""))
        }
        HclValue::List(items) => {
            if items.is_empty() {
                return Ok("[]".into());
            }
            let inner: Vec<String> = items
                .iter()
                .map(|v| render_value(v, indent))
                .collect::<Result<_, _>>()?;
            Ok(format!("[{}]", inner.join(", ")))
        }
        HclValue::Map(entries) => {
            if entries.is_empty() {
                return Ok("{}".into());
            }
            let pad = "  ".repeat(indent + 1);
            let closing_pad = "  ".repeat(indent);
            let mut buf = String::from("{\n");
            for (k, v) in entries {
                let rendered = render_value(v, indent + 1)?;
                writeln!(buf, "{pad}{k} = {rendered}")?;
            }
            write!(buf, "{closing_pad}}}")?;
            Ok(buf)
        }
    }
}

fn escape_hcl_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
        .replace("${", "$${")
        .replace("%{", "%%{")
}

/// Sanitize an HCL label — only alphanumeric, hyphens, underscores allowed.
pub fn sanitize_hcl_label(label: &str) -> String {
    label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Sanitize an HCL reference — only allows safe chars to prevent injection.
fn sanitize_hcl_reference(r: &str) -> String {
    r.chars()
        .filter(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '-' | '.' | '[' | ']' | '(' | ')' | '"' | ',')
        })
        .collect()
}

/// Render multiple HCL blocks separated by blank lines.
pub fn render_blocks(blocks: &[HclBlock]) -> String {
    blocks
        .iter()
        .map(|b| b.render())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[rustfmt::skip]
    fn test_resource_block_renders() {
        let hcl = HclBlock::resource("azurerm_resource_group", "rg").attr_str("name", "my-rg").attr_str("location", "eastus").render();
        assert!(hcl.contains("resource \"azurerm_resource_group\" \"rg\"") && hcl.contains("name = \"my-rg\"") && hcl.ends_with("}\n"));
    }

    #[test]
    #[rustfmt::skip]
    fn test_nested_provider_and_reference() {
        assert!(HclBlock::provider("azurerm").block(HclBlock::nested("features")).render().contains("features {"));
        assert!(HclBlock::resource("azurerm_key_vault", "kv").attr_ref("location", "azurerm_resource_group.rg.location").render().contains("location = azurerm_resource_group.rg.location"));
    }

    #[test]
    #[rustfmt::skip]
    fn test_list_bool_int_attributes() {
        let hcl = HclBlock::nested("ap").attr_str_list("perms", &["Get", "List"]).attr_bool("enabled", true).attr_int("days", 30).render();
        assert!(hcl.contains("[\"Get\", \"List\"]") && hcl.contains("enabled = true") && hcl.contains("days = 30"));
    }

    #[test]
    #[rustfmt::skip]
    fn test_variable_output_comment_map_blocks() {
        assert!(HclBlock::variable("location").attr_str("default", "eastus").render().contains("variable \"location\" {"));
        let out = HclBlock::output("rg_id").attr_ref("value", "rg.id").render();
        assert!(out.contains("output \"rg_id\" {") && out.contains("value = rg.id"));
        assert!(HclBlock::resource("azurerm_key_vault", "kv").comment("INTENTIONAL MISCONFIGURATION").attr_str("name", "kv-test").render().contains("# INTENTIONAL MISCONFIGURATION"));
        let r = HclBlock::resource("azurerm_linux_web_app", "app").attr_map("app_settings", vec![("KEY", "value")]).render();
        assert!(r.contains("app_settings = {") && r.contains("KEY = \"value\""));
    }

    #[test]
    #[rustfmt::skip]
    fn test_render_blocks_and_braces() {
        let blocks = vec![HclBlock::resource("azurerm_resource_group", "rg").attr_str("name", "rg"), HclBlock::resource("azurerm_key_vault", "kv").attr_str("name", "kv")];
        assert!(render_blocks(&blocks).contains("}\n\n"));
        let hcl = HclBlock::resource("azurerm_key_vault", "kv").block(HclBlock::nested("access_policy").attr_str_list("perms", &["Get"])).block(HclBlock::nested("network_acls").attr_str("default_action", "Deny")).render();
        assert_eq!(hcl.matches('{').count(), hcl.matches('}').count());
    }

    #[test]
    #[rustfmt::skip]
    fn test_escape_and_sanitize() {
        assert_eq!(escape_hcl_string("say \"hi\""), "say \\\"hi\\\"");
        assert_eq!(escape_hcl_string("line1\nline2"), "line1\\nline2");
        assert_eq!(escape_hcl_string("a\tb"), "a\\tb");
        assert_eq!(escape_hcl_string("${var.x}"), "$${var.x}");
        assert_eq!(escape_hcl_string("%{if x}"), "%%{if x}");
        assert_eq!(sanitize_hcl_label("my-resource_1"), "my-resource_1");
        assert_eq!(sanitize_hcl_label("../etc/passwd"), "___etc_passwd");
        assert_eq!(sanitize_hcl_label("name with spaces"), "name_with_spaces");
    }

    #[test]
    #[rustfmt::skip]
    fn test_terraform_data_blocks() {
        let rp = HclBlock::nested("required_providers").attr("azurerm", HclValue::Map(vec![("source".into(), HclValue::String("hashicorp/azurerm".into()))]));
        assert!(HclBlock::terraform().block(rp).render().contains("source = \"hashicorp/azurerm\""));
        assert!(HclBlock::data("azurerm_client_config", "current").render().contains("data \"azurerm_client_config\""));
    }

    #[test]
    #[rustfmt::skip]
    fn test_sanitize_reference_label_and_interpolated() {
        assert_eq!(sanitize_hcl_reference("azurerm_resource_group.rg.location"), "azurerm_resource_group.rg.location");
        assert_eq!(sanitize_hcl_reference("}\nresource \"null\" \"evil\" {"), "resource\"null\"\"evil\"");
        assert!(!HclBlock::resource("t", "x").attr_ref("ref", "good.value}\nevil {").render().lines().find(|l| l.contains("ref = ")).unwrap().contains('{'));
        let rendered = HclBlock::terraform().block(HclBlock::nested_with_label("backend", "azurerm").attr_str("key", "test.tfstate")).render();
        assert!(rendered.contains("backend \"azurerm\" {") && rendered.contains("key = \"test.tfstate\""));
        let out = HclBlock::output("url").attr_interpolated("value", "https://${azurerm_linux_web_app.app.default_hostname}").render();
        assert!(out.contains("\"https://${azurerm_linux_web_app.app.default_hostname}\""), "interpolation must preserve ${{}}");
    }
}
