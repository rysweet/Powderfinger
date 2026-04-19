use super::helpers;
use super::*;
use pf_agent::card::AgentCard;
use pf_agent::result::AgentStatus;
use pf_types::weakness::Severity;

fn mk_card(name: &str) -> AgentCard {
    AgentCard {
        name: name.into(),
        role: "test".into(),
        system_prompt: "p".into(),
        model: "m".into(),
        tools: vec![],
        team: None,
        max_tokens: 1024,
        temperature: 0.0,
    }
}

fn mk_target(cwe: &str) -> crate::phases::DeepDiveTarget {
    crate::phases::DeepDiveTarget {
        cwe_id: cwe.into(),
        resource_id: "r".into(),
        initial_confidence: 0.5,
        consensus_count: 1,
    }
}

#[test]
fn select_specialists_routes_secrets_cwes_to_secrets_auditor() {
    let cards = vec![
        mk_card("secrets-auditor"),
        mk_card("attack-path-synthesizer"),
    ];
    let targets = vec![mk_target("CWE-798"), mk_target("CWE-311")];
    let chosen = helpers::select_specialists(&cards, &targets);
    assert!(chosen.contains(&"secrets-auditor".to_string()));
    assert!(chosen.contains(&"attack-path-synthesizer".to_string()));
}

#[test]
fn select_specialists_routes_iam_cwes_to_iam_path_analyst() {
    let cards = vec![
        mk_card("iam-path-analyst"),
        mk_card("attack-path-synthesizer"),
    ];
    let targets = vec![mk_target("CWE-862")];
    let chosen = helpers::select_specialists(&cards, &targets);
    assert!(chosen.contains(&"iam-path-analyst".to_string()));
}

#[test]
fn select_specialists_routes_network_cwes_to_network_mapper() {
    let cards = vec![
        mk_card("network-exposure-mapper"),
        mk_card("attack-path-synthesizer"),
    ];
    let targets = vec![mk_target("CWE-693"), mk_target("CWE-400")];
    let chosen = helpers::select_specialists(&cards, &targets);
    assert!(chosen.contains(&"network-exposure-mapper".to_string()));
}

#[test]
fn select_specialists_falls_back_to_first_three_cards_when_no_match() {
    // CWE list matches no specialist; cards do not contain attack-path-synthesizer
    let cards = vec![mk_card("a"), mk_card("b"), mk_card("c"), mk_card("d")];
    let targets = vec![mk_target("CWE-9999")];
    let chosen = helpers::select_specialists(&cards, &targets);
    // Falls back to first 3
    assert_eq!(chosen, vec!["a", "b", "c"]);
}

#[test]
fn select_specialists_skips_unavailable_cards() {
    // CWE matches secrets-auditor but card not loaded — only attack-path-synth gets through
    let cards = vec![mk_card("attack-path-synthesizer")];
    let targets = vec![mk_target("CWE-311")];
    let chosen = helpers::select_specialists(&cards, &targets);
    assert_eq!(chosen, vec!["attack-path-synthesizer"]);
}

#[test]
fn select_debate_agents_picks_named_when_present() {
    let cards = vec![
        mk_card("finding-triage"),
        mk_card("red-team-agent"),
        mk_card("verdict-synthesizer"),
        mk_card("extra"),
    ];
    let chosen = helpers::select_debate_agents(&cards);
    assert_eq!(
        chosen,
        ["finding-triage", "red-team-agent", "verdict-synthesizer"]
    );
}

#[test]
fn select_debate_agents_falls_back_to_index_when_missing() {
    let cards = vec![mk_card("alpha"), mk_card("beta"), mk_card("gamma")];
    let chosen = helpers::select_debate_agents(&cards);
    assert_eq!(chosen, ["alpha", "beta", "gamma"]);
}

#[test]
#[should_panic(expected = "select_debate_agents requires")]
fn select_debate_agents_panics_with_too_few_cards() {
    let cards = vec![mk_card("a"), mk_card("b")];
    let _ = helpers::select_debate_agents(&cards);
}

#[test]
fn build_workflow_def_pipeline_default() {
    let cards = vec![mk_card("a"), mk_card("b")];
    let def = helpers::build_workflow_def(&cards, &pf_workflow::WorkflowPattern::Pipeline);
    assert_eq!(def.name, "investigation");
}

#[test]
fn build_workflow_def_swarm() {
    let cards = vec![mk_card("a"), mk_card("b")];
    let def = helpers::build_workflow_def(&cards, &pf_workflow::WorkflowPattern::Swarm);
    assert_eq!(def.name, "investigation");
}

#[test]
fn build_workflow_def_debate_with_three_cards() {
    let cards = vec![mk_card("a"), mk_card("b"), mk_card("c")];
    let def = helpers::build_workflow_def(&cards, &pf_workflow::WorkflowPattern::Debate);
    assert_eq!(def.name, "investigation");
}

#[test]
fn build_workflow_def_debate_falls_back_to_pipeline_with_too_few_cards() {
    let cards = vec![mk_card("a")];
    let def = helpers::build_workflow_def(&cards, &pf_workflow::WorkflowPattern::Debate);
    assert_eq!(def.name, "investigation");
}

#[tokio::test]
async fn enumerate_across_subscriptions_empty_list_no_az_returns_empty_no_demo() {
    let result =
        helpers::enumerate_across_subscriptions(Some("/nonexistent/dir"), &[], false).await;
    assert!(result.is_empty());
}

#[tokio::test]
async fn enumerate_across_subscriptions_empty_list_no_az_returns_samples_in_demo_mode() {
    let result = helpers::enumerate_across_subscriptions(Some("/nonexistent/dir"), &[], true).await;
    // demo_mode swaps in the sample resources
    assert_eq!(result.len(), 6);
}

#[tokio::test]
async fn enumerate_across_subscriptions_with_subs_no_az_returns_empty_no_demo() {
    let result =
        helpers::enumerate_across_subscriptions(Some("/nonexistent/dir"), &["sub-1".into()], false)
            .await;
    assert!(result.is_empty());
}

#[tokio::test]
async fn enumerate_across_subscriptions_with_subs_no_az_returns_samples_in_demo_mode() {
    let result =
        helpers::enumerate_across_subscriptions(Some("/nonexistent/dir"), &["sub-1".into()], true)
            .await;
    assert_eq!(result.len(), 6);
}

#[test]
fn findings_to_agent_result_with_nan_confidence_yields_zero() {
    use pf_agent::context::Finding;
    let findings = vec![Finding {
        id: "1".into(),
        cwe_id: "CWE-1".into(),
        title: "t".into(),
        description: "d".into(),
        severity: Severity::Medium,
        resource_id: "r".into(),
        resource_type: "rt".into(),
        evidence: "e".into(),
        remediation: None,
        confidence: f64::NAN,
        agent_name: "a".into(),
        attack_techniques: vec![],
        compliance: vec![],
    }];
    let result = findings_to_agent_result("agent", &findings);
    assert_eq!(result.confidence, 0.0);
}

#[test]
fn publish_agent_results_with_no_bus_is_noop() {
    use pf_agent::result::AgentResult;
    let result = AgentResult {
        agent_name: "a".into(),
        model: "m".into(),
        status: AgentStatus::Success,
        findings: vec![],
        confidence: 0.0,
        prompt_tokens: 0,
        completion_tokens: 0,
        cost_usd: 0.0,
        duration_ms: 0,
        reasoning: None,
    };
    helpers::publish_agent_results(&None, &[result], "phase");
    // No panic — fully covers the early-return branch
}

#[test]
fn save_snapshot_does_not_panic_on_io_failure() {
    use crate::{InvestigationConfig, InvestigationSummary};
    use pf_agent::context::Finding;

    // Switch CWD to a temp dir we own so the "outputs/investigations" path is writable.
    // (save_snapshot logs warnings on failure but never panics.)
    let tmp = std::env::temp_dir().join(format!("pf-snap-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let prior = std::env::current_dir().unwrap();
    std::env::set_current_dir(&tmp).unwrap();

    let config = InvestigationConfig {
        tenant_id: "t".into(),
        subscription_filter: None,
        resource_group_filter: None,
        pattern: pf_workflow::WorkflowPattern::Pipeline,
        agents_dir: "a".into(),
        max_depth: 1,
        azure_config_dir: None,
        message_bus: None,
        demo_mode: false,
    };
    let summary = InvestigationSummary {
        tenant_id: "t".into(),
        pattern: pf_workflow::WorkflowPattern::Pipeline,
        resources_scanned: 0,
        findings_count: 0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        low_count: 0,
        total_cost_usd: 0.0,
        duration_ms: 0,
        agentic_success_rate: None,
    };
    let findings: Vec<Finding> = vec![];
    helpers::save_snapshot(&config, &summary, &findings, 0, 0);

    // Cleanup
    std::env::set_current_dir(prior).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}
