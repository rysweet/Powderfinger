//! TDD tests for multi-cloud resource types (#222).
//! Tests CloudProvider, CloudResourceType, ResourceCategory.

use super::*;

// ─── CloudProvider ──────────────────────────────────────────────────

#[test]
fn cloud_provider_serialization() {
    let cases = vec![
        (CloudProvider::Azure, "\"azure\""),
        (CloudProvider::Aws, "\"aws\""),
        (CloudProvider::Gcp, "\"gcp\""),
    ];
    for (p, expected) in cases {
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(json, expected, "Provider {p:?} serialization mismatch");
    }
}

#[test]
fn cloud_provider_roundtrip() {
    let p = CloudProvider::Aws;
    let json = serde_json::to_string(&p).unwrap();
    let parsed: CloudProvider = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, p);
}

#[test]
fn cloud_provider_display() {
    assert_eq!(CloudProvider::Azure.to_string(), "Azure");
    assert_eq!(CloudProvider::Aws.to_string(), "AWS");
    assert_eq!(CloudProvider::Gcp.to_string(), "GCP");
}

// SEC-CLOUD-3: Unknown enum variants fail deserialization
#[test]
fn unknown_provider_fails_deserialization() {
    let result = serde_json::from_str::<CloudProvider>("\"oracle\"");
    assert!(
        result.is_err(),
        "unknown provider should fail deserialization"
    );
}

// ─── AwsResourceType ────────────────────────────────────────────────

#[test]
fn aws_resource_type_serialization() {
    let rt = AwsResourceType::S3Bucket;
    let json = serde_json::to_string(&rt).unwrap();
    assert_eq!(json, "\"s3_bucket\"");
}

#[test]
fn aws_resource_type_roundtrip() {
    let rt = AwsResourceType::IamRole;
    let json = serde_json::to_string(&rt).unwrap();
    let parsed: AwsResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, rt);
}

// SEC-CLOUD-3: Unknown AWS variants fail
#[test]
fn unknown_aws_resource_fails_deserialization() {
    let result = serde_json::from_str::<AwsResourceType>("\"nonexistent_service\"");
    assert!(result.is_err());
}

// ─── GcpResourceType ────────────────────────────────────────────────

#[test]
fn gcp_resource_type_serialization() {
    let rt = GcpResourceType::CloudStorage;
    let json = serde_json::to_string(&rt).unwrap();
    assert_eq!(json, "\"cloud_storage\"");
}

#[test]
fn gcp_resource_type_roundtrip() {
    let rt = GcpResourceType::ComputeInstance;
    let json = serde_json::to_string(&rt).unwrap();
    let parsed: GcpResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, rt);
}

// SEC-CLOUD-3: Unknown GCP variants fail
#[test]
fn unknown_gcp_resource_fails_deserialization() {
    let result = serde_json::from_str::<GcpResourceType>("\"nonexistent_service\"");
    assert!(result.is_err());
}

// ─── CloudResourceType wrapper ──────────────────────────────────────

#[test]
fn cloud_resource_type_azure_wraps_existing() {
    let crt = CloudResourceType::Azure(AzureResourceType::KeyVault);
    let json = serde_json::to_string(&crt).unwrap();
    let parsed: CloudResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, crt);
}

#[test]
fn cloud_resource_type_aws() {
    let crt = CloudResourceType::Aws(AwsResourceType::S3Bucket);
    let json = serde_json::to_string(&crt).unwrap();
    let parsed: CloudResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, crt);
}

#[test]
fn cloud_resource_type_gcp() {
    let crt = CloudResourceType::Gcp(GcpResourceType::CloudStorage);
    let json = serde_json::to_string(&crt).unwrap();
    let parsed: CloudResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, crt);
}

#[test]
fn cloud_resource_type_provider() {
    assert_eq!(
        CloudResourceType::Azure(AzureResourceType::KeyVault).provider(),
        CloudProvider::Azure,
    );
    assert_eq!(
        CloudResourceType::Aws(AwsResourceType::S3Bucket).provider(),
        CloudProvider::Aws,
    );
    assert_eq!(
        CloudResourceType::Gcp(GcpResourceType::CloudStorage).provider(),
        CloudProvider::Gcp,
    );
}

// ─── ResourceCategory ───────────────────────────────────────────────

#[test]
fn resource_category_serialization() {
    let c = ResourceCategory::Compute;
    let json = serde_json::to_string(&c).unwrap();
    assert_eq!(json, "\"compute\"");
}

#[test]
fn resource_category_roundtrip() {
    let categories = vec![
        ResourceCategory::Compute,
        ResourceCategory::Storage,
        ResourceCategory::Database,
        ResourceCategory::Network,
        ResourceCategory::Identity,
        ResourceCategory::Secrets,
        ResourceCategory::Messaging,
        ResourceCategory::Monitoring,
        ResourceCategory::Container,
    ];
    for c in categories {
        let json = serde_json::to_string(&c).unwrap();
        let parsed: ResourceCategory = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, c);
    }
}

// ─── Backward compatibility ─────────────────────────────────────────

#[test]
fn existing_azure_resource_type_unchanged() {
    // Verify AzureResourceType still works identically
    let rt = AzureResourceType::KeyVault;
    let json = serde_json::to_string(&rt).unwrap();
    assert_eq!(json, "\"key_vault\"");
    let parsed: AzureResourceType = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, rt);
}

#[test]
fn existing_resource_plan_still_works() {
    let plan = ResourcePlan::new("CWE-test");
    let json = serde_json::to_string(&plan).unwrap();
    let parsed: ResourcePlan = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.weakness_id, "CWE-test");
}
