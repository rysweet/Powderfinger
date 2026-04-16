use super::*;

// ---------------------------------------------------------------------------
// Unit tests for the resource bridge
// ---------------------------------------------------------------------------

#[test]
fn test_snake_to_camel() {
    assert_eq!(snake_to_camel("retention_in_days"), "retentionInDays");
    assert_eq!(snake_to_camel("enableSoftDelete"), "enableSoftDelete");
    assert_eq!(snake_to_camel("network_rules"), "networkRules");
    assert_eq!(snake_to_camel("a"), "a");
}

#[test]
fn test_resource_type_mapping_covers_common_variants() {
    let types = vec![
        AzureResourceType::KeyVault,
        AzureResourceType::WebApp,
        AzureResourceType::FunctionApp,
        AzureResourceType::StorageAccount,
        AzureResourceType::SqlDatabase,
        AzureResourceType::CosmosDb,
        AzureResourceType::VirtualMachine,
        AzureResourceType::ContainerInstance,
        AzureResourceType::LogAnalytics,
        AzureResourceType::RoleAssignment,
        AzureResourceType::ResourceGroup,
    ];
    for rt in types {
        let s = resource_type_to_scanner_string(&rt);
        assert!(!s.is_empty(), "empty string for {:?}", rt);
        assert!(s.contains('/'), "missing '/' for {:?}", rt);
    }
}

#[test]
fn test_resource_to_azure_resource_populates_properties() {
    let resource = Resource {
        resource_type: AzureResourceType::LogAnalytics,
        name: "log-test".into(),
        configuration: HashMap::new(),
        intentional_misconfigs: vec![pf_types::resource::Misconfiguration {
            name: "retention".into(),
            description: "Low retention".into(),
            setting: "retention_in_days".into(),
            vulnerable_value: serde_json::json!(30),
            secure_value: serde_json::json!(90),
            cwe_ids: vec!["CWE-532".into()],
        }],
        depends_on: vec![],
    };
    let az = resource_to_azure_resource(&resource, "CWE-532");
    assert_eq!(az.properties["retention_in_days"], serde_json::json!(30));
    assert_eq!(az.properties["retentionInDays"], serde_json::json!(30));
    assert!(az.resource_type.contains("OperationalInsights"));
}

#[test]
fn test_plan_to_azure_resources_nonempty() {
    let planner = TerrainPlanner::new();
    let plan = planner.plan_for_cwe("CWE-532");
    let resources = plan_to_azure_resources(&plan);
    assert!(!resources.is_empty());
    assert!(
        resources
            .iter()
            .any(|r| r.resource_type.contains("OperationalInsights"))
    );
}

#[test]
fn test_generate_for_cwe_success() {
    let (plan, template, resources) = generate_for_cwe("CWE-532").unwrap();
    assert!(!plan.resources.is_empty());
    assert!(!template.main_tf.is_empty());
    assert!(!resources.is_empty());
}

#[test]
fn test_generate_for_unknown_cwe_fails() {
    assert!(generate_for_cwe("CWE-999999").is_err());
}

#[test]
fn test_config_flattening() {
    let resource = Resource {
        resource_type: AzureResourceType::WebApp,
        name: "app-test".into(),
        configuration: vec![(
            "app_settings".to_string(),
            serde_json::json!({"DB_PASSWORD": "P@ssw0rd123!"}),
        )]
        .into_iter()
        .collect(),
        intentional_misconfigs: vec![],
        depends_on: vec![],
    };
    let az = resource_to_azure_resource(&resource, "CWE-798");
    // Nested key should be flattened to top level
    assert_eq!(
        az.properties["DB_PASSWORD"],
        serde_json::json!("P@ssw0rd123!")
    );
    // Original key preserved
    assert!(az.properties.contains_key("app_settings"));
}

#[test]
fn test_e2e_result_serialization() {
    let (_, template, resources) = generate_for_cwe("CWE-532").unwrap();
    let result = E2eResult {
        cwe_id: "CWE-532".into(),
        terrain_generated: true,
        terraform_generated: !template.main_tf.is_empty(),
        scanner_detected: false,
        score: 0.6,
        resource_count: resources.len(),
        finding_count: 0,
        findings: vec![],
        terraform_lines: template.main_tf.lines().count(),
    };
    let json = serde_json::to_string(&result).unwrap();
    let deser: E2eResult = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.cwe_id, "CWE-532");
    assert!(deser.terrain_generated);
}
