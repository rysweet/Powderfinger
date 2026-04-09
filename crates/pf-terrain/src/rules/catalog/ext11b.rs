use pf_types::resource::AzureResourceType;
use serde_json::json;

use super::super::{TerrainRule, mc, res, rg};

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        // A06: Insecure Design (second half)
        "CWE-579" => Some(cwe_579()),
        "CWE-598" => Some(cwe_598()),
        "CWE-642" => Some(cwe_642()),
        "CWE-646" => Some(cwe_646()),
        "CWE-650" => Some(cwe_650()),
        "CWE-656" => Some(cwe_656()),
        "CWE-657" => Some(cwe_657()),
        "CWE-807" => Some(cwe_807()),
        "CWE-840" => Some(cwe_840()),
        "CWE-841" => Some(cwe_841()),
        "CWE-927" => Some(cwe_927()),
        "CWE-1173" => Some(cwe_1173()),
        _ => None,
    }
}

// === A06: Insecure Design (continued) ===
fn cwe_579() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-579".into(),
        description: "FunctionApp with non-serializable session objects".into(),
        resources: vec![
            rg("CWE-579"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe579",
                &["rg-579"],
                vec![("session_serialization", json!("none"))],
                vec![mc(
                    "bad_serialization",
                    "Session uses non-serializable objects",
                    "session.serialization_mode",
                    json!("none"),
                    json!("json_safe"),
                    "CWE-579",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp stores non-serializable session objects".into()],
    }
}
fn cwe_598() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-598".into(),
        description: "WebApp passing sensitive data via GET query strings".into(),
        resources: vec![
            rg("CWE-598"),
            res(
                AzureResourceType::WebApp,
                "app-cwe598",
                &["rg-598"],
                vec![("sensitive_in_query", json!(true))],
                vec![mc(
                    "sensitive_get",
                    "Sensitive data exposed in GET query strings",
                    "request.sensitive_param_method",
                    json!("GET"),
                    json!("POST"),
                    "CWE-598",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp sends sensitive data in GET parameters".into()],
    }
}
fn cwe_642() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-642".into(),
        description: "FunctionApp with client-controlled critical state".into(),
        resources: vec![
            rg("CWE-642"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe642",
                &["rg-642"],
                vec![("state_source", json!("client"))],
                vec![mc(
                    "client_state",
                    "Critical state data controlled by client",
                    "state.trust_boundary",
                    json!("client"),
                    json!("server"),
                    "CWE-642",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp trusts client-controlled state data".into()],
    }
}
fn cwe_646() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-646".into(),
        description: "FunctionApp relying on file extension for content type".into(),
        resources: vec![
            rg("CWE-646"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe646",
                &["rg-646"],
                vec![("content_type_source", json!("extension"))],
                vec![mc(
                    "extension_trust",
                    "Content type derived from file extension only",
                    "file.content_type_validation",
                    json!("extension"),
                    json!("magic_bytes"),
                    "CWE-646",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp trusts file extension for content type".into()],
    }
}
fn cwe_650() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-650".into(),
        description: "WebApp trusting HTTP methods without validation".into(),
        resources: vec![
            rg("CWE-650"),
            res(
                AzureResourceType::WebApp,
                "app-cwe650",
                &["rg-650"],
                vec![("method_validation", json!(false))],
                vec![mc(
                    "http_method_trust",
                    "App trusts HTTP method for authorization",
                    "site_config.method_restrictions",
                    json!("none"),
                    json!("explicit_allow"),
                    "CWE-650",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp lacks HTTP method validation".into()],
    }
}
fn cwe_656() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-656".into(),
        description: "WebApp relying on security through obscurity".into(),
        resources: vec![
            rg("CWE-656"),
            res(
                AzureResourceType::WebApp,
                "app-cwe656",
                &["rg-656"],
                vec![("security_model", json!("obscurity"))],
                vec![mc(
                    "obscurity_security",
                    "Security relies on hidden URLs or secret paths",
                    "site_config.auth_mode",
                    json!("obscurity"),
                    json!("explicit_authz"),
                    "CWE-656",
                )],
            ),
        ],
        misconfig_descriptions: vec![
            "WebApp relies on obscurity instead of proper controls".into(),
        ],
    }
}
fn cwe_657() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-657".into(),
        description: "WebApp violating multiple secure design principles".into(),
        resources: vec![
            rg("CWE-657"),
            res(
                AzureResourceType::WebApp,
                "app-cwe657",
                &["rg-657"],
                vec![("design_review", json!("failed"))],
                vec![mc(
                    "design_violation",
                    "Multiple secure design principles violated",
                    "site_config.secure_defaults",
                    json!(false),
                    json!(true),
                    "CWE-657",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp violates secure design principles".into()],
    }
}
fn cwe_807() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-807".into(),
        description: "FunctionApp using untrusted inputs for security decisions".into(),
        resources: vec![
            rg("CWE-807"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe807",
                &["rg-807"],
                vec![("auth_source", json!("client_header"))],
                vec![mc(
                    "untrusted_auth_input",
                    "Security decision based on client-supplied data",
                    "auth.trust_boundary",
                    json!("client"),
                    json!("server_verified"),
                    "CWE-807",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp trusts client input for auth decisions".into()],
    }
}
fn cwe_840() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-840".into(),
        description: "WebApp with business logic bypass flaws".into(),
        resources: vec![
            rg("CWE-840"),
            res(
                AzureResourceType::WebApp,
                "app-cwe840",
                &["rg-840"],
                vec![("logic_validation", json!("client_only"))],
                vec![mc(
                    "business_logic",
                    "Business rules enforced only client-side",
                    "app.server_side_validation",
                    json!(false),
                    json!(true),
                    "CWE-840",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp has bypassable business logic".into()],
    }
}
fn cwe_841() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-841".into(),
        description: "FunctionApp with skippable workflow steps".into(),
        resources: vec![
            rg("CWE-841"),
            res(
                AzureResourceType::FunctionApp,
                "func-cwe841",
                &["rg-841"],
                vec![("workflow_enforcement", json!("none"))],
                vec![mc(
                    "skippable_workflow",
                    "Workflow steps can be bypassed by direct access",
                    "workflow.step_enforcement",
                    json!("none"),
                    json!("sequential"),
                    "CWE-841",
                )],
            ),
        ],
        misconfig_descriptions: vec!["FunctionApp allows workflow step bypass".into()],
    }
}
fn cwe_927() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-927".into(),
        description: "WebApp with implicit inter-component trust".into(),
        resources: vec![
            rg("CWE-927"),
            res(
                AzureResourceType::WebApp,
                "app-cwe927",
                &["rg-927"],
                vec![("component_auth", json!("implicit"))],
                vec![mc(
                    "implicit_trust",
                    "Components communicate without explicit authentication",
                    "service.auth_mode",
                    json!("implicit"),
                    json!("mutual_tls"),
                    "CWE-927",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp uses implicit trust between components".into()],
    }
}
fn cwe_1173() -> TerrainRule {
    TerrainRule {
        cwe_id: "CWE-1173".into(),
        description: "WebApp not using validation framework".into(),
        resources: vec![
            rg("CWE-1173"),
            res(
                AzureResourceType::WebApp,
                "app-cwe1173",
                &["rg-1173"],
                vec![("validation_framework", json!("none"))],
                vec![mc(
                    "no_validation_framework",
                    "App does not use framework input validation",
                    "app.validation_mode",
                    json!("manual"),
                    json!("framework"),
                    "CWE-1173",
                )],
            ),
        ],
        misconfig_descriptions: vec!["WebApp bypasses framework validation".into()],
    }
}
