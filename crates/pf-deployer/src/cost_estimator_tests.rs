use super::*;

const HCL_SINGLE_STORAGE: &str = r#"
        resource "azurerm_resource_group" "rg" { name = "rg1" location = "eastus" }
        resource "azurerm_storage_account" "sa" {
            name                     = "sa1"
            resource_group_name      = azurerm_resource_group.rg.name
            location                 = "eastus"
            account_tier             = "Standard"
            account_replication_type = "LRS"
        }
    "#;

const HCL_WEB_APP: &str = r#"
        resource "azurerm_resource_group" "rg" { name = "rg" }
        resource "azurerm_service_plan" "sp" { name = "sp" }
        resource "azurerm_linux_web_app" "app" { name = "app" }
        resource "azurerm_application_insights" "ai" { name = "ai" }
        resource "azurerm_log_analytics_workspace" "la" { name = "la" }
    "#;

const HCL_SQLI: &str = r#"
        resource "azurerm_resource_group" "rg" {}
        resource "azurerm_mssql_server" "srv" {}
        resource "azurerm_mssql_database" "db" {}
        resource "azurerm_key_vault" "kv" {}
        # comment line should not count: resource "azurerm_storage_account" "x" {}
    "#;

const HCL_VM_FARM: &str = r#"
        resource "azurerm_resource_group" "rg" {}
        resource "azurerm_virtual_network" "vn" {}
        resource "azurerm_subnet" "sn" {}
        resource "azurerm_network_security_group" "nsg" {}
        resource "azurerm_public_ip" "pip1" {}
        resource "azurerm_network_interface" "nic1" {}
        resource "azurerm_linux_virtual_machine" "vm1" {}
        resource "azurerm_public_ip" "pip2" {}
        resource "azurerm_network_interface" "nic2" {}
        resource "azurerm_linux_virtual_machine" "vm2" {}
    "#;

const HCL_COSMOS_FN: &str = r#"
        resource "azurerm_resource_group" "rg" {}
        resource "azurerm_cosmosdb_account" "cos" {}
        resource "azurerm_service_plan" "sp" {}
        resource "azurerm_linux_function_app" "fn" {}
        resource "azurerm_storage_account" "st" {}
        resource "azurerm_key_vault" "kv" {}
    "#;

#[test]
fn fixture_single_storage() {
    let est = estimate_from_hcl(HCL_SINGLE_STORAGE).unwrap();
    assert_eq!(
        est.lines
            .iter()
            .find(|l| l.resource_type == "azurerm_storage_account")
            .unwrap()
            .count,
        1
    );
    assert!(est.estimated_monthly_usd > 0.0);
    assert!((est.estimated_monthly_usd - 5.0 * COST_BUFFER).abs() < 0.01);
}

#[test]
fn fixture_web_app() {
    let est = estimate_from_hcl(HCL_WEB_APP).unwrap();
    // plan + ai + la ≈ 54.75 + 5 + 10 = 69.75 base
    assert!(est.base_monthly_usd > 60.0);
    assert!(est.estimated_monthly_usd > est.base_monthly_usd);
}

#[test]
fn fixture_sqli_ignores_comments() {
    let est = estimate_from_hcl(HCL_SQLI).unwrap();
    assert!(
        est.lines
            .iter()
            .all(|l| l.resource_type != "azurerm_storage_account")
    );
    assert_eq!(
        est.lines
            .iter()
            .find(|l| l.resource_type == "azurerm_mssql_database")
            .unwrap()
            .count,
        1
    );
}

#[test]
fn fixture_vm_farm_counts_pairs() {
    let est = estimate_from_hcl(HCL_VM_FARM).unwrap();
    let vm = est
        .lines
        .iter()
        .find(|l| l.resource_type == "azurerm_linux_virtual_machine")
        .unwrap();
    assert_eq!(vm.count, 2);
    let pip = est
        .lines
        .iter()
        .find(|l| l.resource_type == "azurerm_public_ip")
        .unwrap();
    assert_eq!(pip.count, 2);
}

#[test]
fn fixture_cosmos_function() {
    let est = estimate_from_hcl(HCL_COSMOS_FN).unwrap();
    assert!(
        est.lines
            .iter()
            .any(|l| l.resource_type == "azurerm_cosmosdb_account")
    );
    assert!(
        est.lines
            .iter()
            .any(|l| l.resource_type == "azurerm_linux_function_app")
    );
}

#[test]
fn exceeds_threshold_triggers() {
    let est = estimate_from_hcl(HCL_VM_FARM).unwrap();
    assert!(est.exceeds(1.0));
    assert!(!est.exceeds(10_000.0));
}

#[test]
fn buffer_is_20_percent() {
    let est = estimate_from_hcl(HCL_SINGLE_STORAGE).unwrap();
    assert!((est.buffer - 1.20).abs() < 1e-9);
    assert!((est.estimated_monthly_usd - round2(est.base_monthly_usd * 1.20)).abs() < 0.01);
}

#[test]
fn plan_json_counts_nested_modules() {
    let json = r#"{
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"type": "azurerm_storage_account", "mode": "managed", "name": "a"}
                    ],
                    "child_modules": [
                        {"resources": [
                            {"type": "azurerm_storage_account", "mode": "managed", "name": "b"},
                            {"type": "azurerm_key_vault", "mode": "managed", "name": "kv"},
                            {"type": "azurerm_client_config", "mode": "data", "name": "c"}
                        ]}
                    ]
                }
            }
        }"#;
    let est = estimate_from_plan_json(json).unwrap();
    let sa = est
        .lines
        .iter()
        .find(|l| l.resource_type == "azurerm_storage_account")
        .unwrap();
    assert_eq!(sa.count, 2);
    let kv = est
        .lines
        .iter()
        .find(|l| l.resource_type == "azurerm_key_vault")
        .unwrap();
    assert_eq!(kv.count, 1);
    // data source ignored
    assert!(
        est.lines
            .iter()
            .all(|l| l.resource_type != "azurerm_client_config")
    );
}

#[test]
fn unknown_resource_uses_default() {
    let hcl = r#"resource "azurerm_made_up_thing" "x" {}"#;
    let est = estimate_from_hcl(hcl).unwrap();
    assert_eq!(
        est.unknown_resource_types,
        vec!["azurerm_made_up_thing".to_string()]
    );
    assert!(est.base_monthly_usd > 0.0);
}

#[test]
fn estimate_for_dir_reads_tf_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.tf"), HCL_SINGLE_STORAGE).unwrap();
    let est = estimate_for_dir(dir.path()).unwrap();
    assert!(est.estimated_monthly_usd > 0.0);
    assert_eq!(est.source, "hcl");
}

#[test]
fn estimate_for_dir_prefers_plan_json() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.tf"), HCL_VM_FARM).unwrap();
    let json = r#"{"planned_values":{"root_module":{"resources":[
            {"type":"azurerm_storage_account","mode":"managed","name":"a"}
        ]}}}"#;
    std::fs::write(dir.path().join("plan.json"), json).unwrap();
    let est = estimate_for_dir(dir.path()).unwrap();
    assert_eq!(est.source, "plan-json");
    assert_eq!(est.lines.len(), 1);
}

#[test]
fn report_includes_estimate_line() {
    let est = estimate_from_hcl(HCL_SINGLE_STORAGE).unwrap();
    let r = est.format_report();
    assert!(r.contains("ESTIMATE"));
    assert!(r.contains("approximate"));
}
