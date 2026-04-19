//! Extra tests for pf-workflow top-level types.

use super::*;

#[test]
fn test_all_workflow_pattern_variants_serde() {
    let variants = [
        WorkflowPattern::Pipeline,
        WorkflowPattern::Debate,
        WorkflowPattern::Swarm,
        WorkflowPattern::Hierarchical,
        WorkflowPattern::MapReduce,
        WorkflowPattern::Consensus,
        WorkflowPattern::Iterative,
    ];
    for v in &variants {
        let json = serde_json::to_string(v).unwrap();
        let deser: WorkflowPattern = serde_json::from_str(&json).unwrap();
        assert_eq!(&deser, v);
    }
}

#[test]
fn test_all_pattern_display_strings() {
    assert_eq!(WorkflowPattern::Pipeline.to_string(), "pipeline");
    assert_eq!(WorkflowPattern::Debate.to_string(), "debate");
    assert_eq!(WorkflowPattern::Swarm.to_string(), "swarm");
    assert_eq!(WorkflowPattern::Hierarchical.to_string(), "hierarchical");
    assert_eq!(WorkflowPattern::MapReduce.to_string(), "map-reduce");
    assert_eq!(WorkflowPattern::Consensus.to_string(), "consensus");
    assert_eq!(WorkflowPattern::Iterative.to_string(), "iterative");
}

#[test]
fn test_workflow_status_all_variants_serde() {
    let statuses = [
        WorkflowStatus::Complete,
        WorkflowStatus::PartialComplete,
        WorkflowStatus::Failed,
        WorkflowStatus::Converged,
    ];
    for s in &statuses {
        let json = serde_json::to_string(s).unwrap();
        let deser: WorkflowStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(&deser, s);
    }
}

#[test]
fn test_workflow_status_equality() {
    assert_eq!(WorkflowStatus::Complete, WorkflowStatus::Complete);
    assert_ne!(WorkflowStatus::Complete, WorkflowStatus::Failed);
    assert_ne!(WorkflowStatus::PartialComplete, WorkflowStatus::Converged);
}

#[test]
fn test_workflow_def_hierarchical() {
    let def = WorkflowDef {
        name: "hier-scan".into(),
        pattern: WorkflowPattern::Hierarchical,
        agent_names: vec!["lead".into(), "specialist-a".into(), "specialist-b".into()],
        max_iterations: 1,
        convergence_threshold: 0.0,
    };
    assert_eq!(def.pattern, WorkflowPattern::Hierarchical);
    assert_eq!(def.agent_names.len(), 3);
    assert_eq!(def.agent_names[0], "lead");
}

#[test]
fn test_workflow_def_mapreduce() {
    let def = WorkflowDef {
        name: "mr-scan".into(),
        pattern: WorkflowPattern::MapReduce,
        agent_names: vec!["mapper-1".into(), "mapper-2".into()],
        max_iterations: 1,
        convergence_threshold: 0.0,
    };
    assert_eq!(def.pattern, WorkflowPattern::MapReduce);
    assert_eq!(def.agent_names.len(), 2);
}

#[test]
fn test_workflow_def_consensus() {
    let def = WorkflowDef {
        name: "consensus-validate".into(),
        pattern: WorkflowPattern::Consensus,
        agent_names: vec!["voter-a".into(), "voter-b".into(), "voter-c".into()],
        max_iterations: 1,
        convergence_threshold: 0.66,
    };
    assert_eq!(def.pattern, WorkflowPattern::Consensus);
    assert_eq!(def.agent_names.len(), 3);
    assert!((def.convergence_threshold - 0.66).abs() < f64::EPSILON);
}

#[test]
fn test_workflow_def_iterative() {
    let def = WorkflowDef {
        name: "iterative-deep".into(),
        pattern: WorkflowPattern::Iterative,
        agent_names: vec!["scanner".into(), "analyzer".into()],
        max_iterations: 5,
        convergence_threshold: 0.9,
    };
    assert_eq!(def.pattern, WorkflowPattern::Iterative);
    assert_eq!(def.max_iterations, 5);
    assert!((def.convergence_threshold - 0.9).abs() < f64::EPSILON);
}

#[test]
fn test_workflow_def_serde_roundtrip() {
    let def = WorkflowDef::pipeline("test-pipe", vec!["a", "b", "c"]);
    let json = serde_json::to_string(&def).unwrap();
    let deser: WorkflowDef = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.name, "test-pipe");
    assert_eq!(deser.pattern, WorkflowPattern::Pipeline);
    assert_eq!(deser.agent_names, vec!["a", "b", "c"]);
    assert_eq!(deser.max_iterations, 1);
}

#[test]
fn test_debate_def_serde_roundtrip() {
    let def = WorkflowDef::debate("d-test", "pro", "con", "synth");
    let json = serde_json::to_string(&def).unwrap();
    let deser: WorkflowDef = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.pattern, WorkflowPattern::Debate);
    assert_eq!(deser.agent_names, vec!["pro", "con", "synth"]);
    assert_eq!(deser.max_iterations, 3);
    assert!((deser.convergence_threshold - 0.8).abs() < f64::EPSILON);
}

#[test]
fn test_pipeline_empty_agents() {
    let def = WorkflowDef::pipeline("empty", vec![]);
    assert_eq!(def.agent_names.len(), 0);
    assert_eq!(def.pattern, WorkflowPattern::Pipeline);
}

#[test]
fn test_swarm_single_agent() {
    let def = WorkflowDef::swarm("solo", vec!["only-one"]);
    assert_eq!(def.agent_names.len(), 1);
    assert_eq!(def.pattern, WorkflowPattern::Swarm);
}

#[test]
fn test_workflow_result_serde_roundtrip() {
    let wr = WorkflowResult {
        workflow_id: "wf-42".into(),
        pattern: WorkflowPattern::Swarm,
        agent_results: vec![],
        merged_findings: vec![],
        total_cost_usd: 2.50,
        total_tokens: 10000,
        duration_ms: 5000,
        status: WorkflowStatus::Complete,
    };
    let json = serde_json::to_string(&wr).unwrap();
    let deser: WorkflowResult = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.workflow_id, "wf-42");
    assert_eq!(deser.pattern, WorkflowPattern::Swarm);
    assert_eq!(deser.status, WorkflowStatus::Complete);
    assert!((deser.total_cost_usd - 2.50).abs() < f64::EPSILON);
    assert_eq!(deser.total_tokens, 10000);
}

#[test]
fn test_workflow_result_with_findings() {
    use pf_agent::context::Finding;
    use pf_types::weakness::Severity;

    let finding = Finding {
        id: "f1".into(),
        cwe_id: "CWE-89".into(),
        title: "SQL Injection".into(),
        description: "Found SQL injection".into(),
        severity: Severity::Critical,
        resource_id: "r1".into(),
        resource_type: "sql_server".into(),
        evidence: "unparameterized query".into(),
        remediation: Some("Use parameterized queries".into()),
        confidence: 0.95,
        agent_name: "scanner".into(),
        attack_techniques: vec![],
        compliance: vec![],
    };

    let wr = WorkflowResult {
        workflow_id: "wf-99".into(),
        pattern: WorkflowPattern::Pipeline,
        agent_results: vec![],
        merged_findings: vec![finding],
        total_cost_usd: 0.0,
        total_tokens: 0,
        duration_ms: 0,
        status: WorkflowStatus::PartialComplete,
    };
    assert_eq!(wr.merged_findings.len(), 1);
    assert_eq!(wr.status, WorkflowStatus::PartialComplete);
}
