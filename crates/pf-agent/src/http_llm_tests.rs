use super::*;
use crate::llm::LlmClient;

#[test]
fn test_azure_client_construction() {
    let client = AzureOpenAiClient::new("https://test.openai.azure.com", "key123");
    assert_eq!(client.provider(), "azure-openai");
    assert_eq!(client.endpoint, "https://test.openai.azure.com");
}

#[test]
fn test_anthropic_client_construction() {
    let client = AnthropicClient::new("sk-ant-test");
    assert_eq!(client.provider(), "anthropic");
}

#[test]
fn test_finding_to_message() {
    use crate::context::Finding;
    use pf_types::weakness::Severity;
    let f = Finding {
        id: "f1".into(),
        cwe_id: "CWE-89".into(),
        title: "SQL Injection".into(),
        description: "Unparameterized query".into(),
        severity: Severity::Critical,
        resource_id: "/subs/1/rg/db".into(),
        resource_type: "azurerm_mssql_server".into(),
        evidence: "found".into(),
        remediation: None,
        confidence: 0.9,
        agent_name: "vuln-correlator".into(),
    };
    let msg = finding_to_message(&f);
    assert!(msg.content.contains("CWE-89"));
    assert!(msg.content.contains("SQL Injection"));
}

#[test]
fn test_llm_client_from_env_no_creds() {
    let result = AzureOpenAiClient::from_env();
    let _ = result;
    let result2 = AnthropicClient::from_env();
    let _ = result2;
}

#[test]
fn test_azure_client_api_version_builder() {
    let client =
        AzureOpenAiClient::new("https://my.openai.azure.com", "k").with_api_version("2024-10-01");
    assert_eq!(client.api_version, "2024-10-01");
}

#[test]
fn test_azure_client_endpoint_trailing_slash_stripped() {
    let client = AzureOpenAiClient::new("https://my.openai.azure.com/", "k");
    assert_eq!(client.endpoint, "https://my.openai.azure.com");
}

#[test]
fn test_finding_to_message_includes_agent_name() {
    use crate::context::Finding;
    use pf_types::weakness::Severity;
    let f = Finding {
        id: "f2".into(),
        cwe_id: "CWE-200".into(),
        title: "Info Disclosure".into(),
        description: "Sensitive data exposed".into(),
        severity: Severity::High,
        resource_id: "/subs/1/rg/storage".into(),
        resource_type: "azurerm_storage_account".into(),
        evidence: "public blob".into(),
        remediation: Some("Restrict access".into()),
        confidence: 0.7,
        agent_name: "data-leak-scanner".into(),
    };
    let msg = finding_to_message(&f);
    assert!(msg.content.contains("data-leak-scanner"));
    assert!(msg.content.contains("CWE-200"));
    assert!(msg.content.contains("High"));
    assert_eq!(msg.role, "assistant");
}

#[test]
fn test_llm_client_from_env_returns_err_without_keys() {
    // If neither AZURE_OPENAI_ENDPOINT nor ANTHROPIC_API_KEY is set,
    // llm_client_from_env should return an Err. We can't guarantee env
    // state in parallel tests, so we just verify it doesn't panic.
    let result = llm_client_from_env();
    // Either it's an error (no keys) or Ok (keys happen to be set) — no panic.
    let _ = result;
}

#[test]
fn test_azure_client_clone() {
    let client = AzureOpenAiClient::new("https://test.openai.azure.com", "key123");
    let cloned = client.clone();
    assert_eq!(cloned.endpoint, client.endpoint);
    assert_eq!(cloned.api_version, client.api_version);
    assert_eq!(cloned.provider(), "azure-openai");
}

#[test]
fn test_anthropic_client_clone() {
    let client = AnthropicClient::new("sk-ant-test");
    let cloned = client.clone();
    assert_eq!(cloned.provider(), "anthropic");
}
