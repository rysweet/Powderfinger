use super::*;
use chrono::Utc;

fn make_activity(op: &str, caller: &str, status: &str, props: serde_json::Value) -> LogEntry {
    LogEntry::Activity(ActivityLogEntry {
        timestamp: Utc::now(),
        operation_name: op.into(),
        resource_id: "/sub/rg/res".into(),
        caller: caller.into(),
        status: status.into(),
        subscription_id: "sub-1".into(),
        correlation_id: None,
        properties: props,
    })
}

#[test]
fn test_role_burst() {
    let logs: Vec<LogEntry> = (0..6)
        .map(|i| {
            LogEntry::Activity(ActivityLogEntry {
                timestamp: Utc::now() - Duration::minutes(i),
                operation_name: "Microsoft.Authorization/roleAssignments/write".into(),
                resource_id: format!("/sub/rg/res{i}"),
                caller: "attacker@co.com".into(),
                status: "Succeeded".into(),
                subscription_id: "sub-1".into(),
                correlation_id: None,
                properties: serde_json::Value::Null,
            })
        })
        .collect();
    assert_eq!(RoleAssignmentBurst::default().evaluate(&logs).len(), 1);
}

#[test]
fn test_self_elevation() {
    let log = make_activity(
        "Microsoft.Authorization/roleAssignments/write",
        "evil@co.com",
        "Succeeded",
        serde_json::json!({"principalId": "evil@co.com", "callerObjectId": "evil@co.com"}),
    );
    assert_eq!(SelfElevation.evaluate(&[log]).len(), 1);
}

#[test]
fn test_global_admin() {
    let log = make_activity(
        "Microsoft.Authorization/roleAssignments/write",
        "admin@co.com",
        "Succeeded",
        serde_json::json!({"roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"}),
    );
    assert_eq!(GlobalAdminAssignment.evaluate(&[log]).len(), 1);
}

#[test]
fn test_sp_credential() {
    let log = make_activity(
        "microsoft.directory/servicePrincipals/credentials/addPassword",
        "dev@co.com",
        "Succeeded",
        serde_json::Value::Null,
    );
    assert_eq!(SpCredentialAddition.evaluate(&[log]).len(), 1);
}

#[test]
fn test_dangerous_role() {
    let log = make_activity(
        "Microsoft.Authorization/roleDefinitions/write",
        "admin@co.com",
        "Succeeded",
        serde_json::json!({"permissions": [{"actions": ["*/write"]}]}),
    );
    assert_eq!(DangerousCustomRole.evaluate(&[log]).len(), 1);
}

#[test]
fn test_conditional_access_disabled() {
    let log = make_activity(
        "microsoft.directory/conditionalAccess/policies/delete",
        "admin@co.com",
        "Succeeded",
        serde_json::Value::Null,
    );
    assert_eq!(ConditionalAccessDisabled.evaluate(&[log]).len(), 1);
}
