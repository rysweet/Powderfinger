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
