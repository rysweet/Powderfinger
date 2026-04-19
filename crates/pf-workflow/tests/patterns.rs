//! Integration tests for the workflow pattern implementations in
//! `pf_workflow::patterns`. Tests live here (not inline in patterns.rs) to
//! keep the production module under the 400-LOC cap.

use async_trait::async_trait;
use pf_agent::Agent;
use pf_agent::AgentError;
use pf_agent::context::{AzureResource, InvestigationContext};
use pf_agent::result::{AgentFinding, AgentResult, AgentStatus};
use pf_types::weakness::Severity;
use pf_workflow::patterns::{
    run_consensus, run_debate, run_hierarchical, run_iterative, run_mapreduce, run_pipeline,
    run_swarm,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug)]
struct StubAgent {
    name: String,
    findings: Vec<AgentFinding>,
    reasoning: Option<String>,
    fail: bool,
    call_count: Arc<AtomicU32>,
}

impl StubAgent {
    fn ok(name: &str) -> Self {
        Self {
            name: name.into(),
            findings: vec![],
            reasoning: None,
            fail: false,
            call_count: Arc::new(AtomicU32::new(0)),
        }
    }

    fn failing(name: &str) -> Self {
        Self {
            fail: true,
            ..Self::ok(name)
        }
    }

    fn with_finding(mut self, f: AgentFinding) -> Self {
        self.findings.push(f);
        self
    }

    fn with_reasoning(mut self, r: &str) -> Self {
        self.reasoning = Some(r.into());
        self
    }
}

#[async_trait]
impl Agent for StubAgent {
    fn name(&self) -> &str {
        &self.name
    }
    fn role(&self) -> &str {
        "stub"
    }
    async fn execute(&self, _ctx: &InvestigationContext) -> Result<AgentResult, AgentError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(AgentError::LlmError("stub".into()));
        }
        let mut r = AgentResult::empty(&self.name, "stub-model");
        r.findings = self.findings.clone();
        r.reasoning = self.reasoning.clone();
        Ok(r)
    }
}

fn finding(cwe: &str) -> AgentFinding {
    AgentFinding {
        cwe_id: cwe.into(),
        title: format!("{cwe} title"),
        description: "d".into(),
        severity: Severity::High,
        resource_id: "/r/1".into(),
        resource_type: "azurerm_storage_account".into(),
        evidence: "ev".into(),
        remediation: None,
        confidence: 0.8,
    }
}

fn ctx() -> InvestigationContext {
    InvestigationContext::new("t", "wf")
}

fn azure_resource(name: &str, rg: &str) -> AzureResource {
    AzureResource {
        resource_id: format!("/subs/1/rg/{rg}/{name}"),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        name: name.into(),
        resource_group: rg.into(),
        location: "eastus".into(),
        properties: HashMap::new(),
    }
}

// ---------------- pipeline ----------------

#[tokio::test]
async fn pipeline_propagates_findings_into_context() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-89"));
    let a2 = StubAgent::ok("a2").with_finding(finding("CWE-79"));
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1), Box::new(a2)];
    let mut c = ctx();
    let r = run_pipeline(&agents, &mut c).await;
    assert_eq!(r.len(), 2);
    assert_eq!(c.findings.len(), 2);
    assert!(c.findings.iter().any(|f| f.cwe_id == "CWE-89"));
    assert!(c.findings.iter().any(|f| f.cwe_id == "CWE-79"));
}

#[tokio::test]
async fn pipeline_records_failed_agent_with_failed_status() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::ok("a1")),
        Box::new(StubAgent::failing("a2")),
    ];
    let mut c = ctx();
    let r = run_pipeline(&agents, &mut c).await;
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].status, AgentStatus::Success);
    assert_eq!(r[1].status, AgentStatus::Failed);
}

#[tokio::test]
async fn pipeline_empty_agents_returns_empty() {
    let agents: Vec<Box<dyn Agent>> = vec![];
    let mut c = ctx();
    let r = run_pipeline(&agents, &mut c).await;
    assert!(r.is_empty());
}

// ---------------- debate ----------------

#[tokio::test]
async fn debate_short_circuits_with_fewer_than_three_agents() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::ok("pro")),
        Box::new(StubAgent::ok("con")),
    ];
    let mut c = ctx();
    let r = run_debate(&agents, &mut c, 1).await;
    assert!(r.is_empty());
}

#[tokio::test]
async fn debate_runs_pro_and_con_for_each_round() {
    let pro = StubAgent::ok("pro").with_reasoning("attack works");
    let con = StubAgent::ok("con").with_reasoning("defense holds");
    let synth = StubAgent::ok("synth").with_finding(finding("CWE-200"));
    let pro_count = pro.call_count.clone();
    let con_count = con.call_count.clone();
    let synth_count = synth.call_count.clone();
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(pro), Box::new(con), Box::new(synth)];
    let mut c = ctx();
    let r = run_debate(&agents, &mut c, 2).await;
    assert_eq!(r.len(), 5);
    assert_eq!(pro_count.load(Ordering::SeqCst), 2);
    assert_eq!(con_count.load(Ordering::SeqCst), 2);
    assert_eq!(synth_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        c.metadata.get("pro_argument").map(String::as_str),
        Some("attack works")
    );
    assert_eq!(
        c.metadata.get("con_argument").map(String::as_str),
        Some("defense holds")
    );
    assert_eq!(c.findings.len(), 1);
}

#[tokio::test]
async fn debate_handles_failing_pro_without_panic() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::failing("pro")),
        Box::new(StubAgent::ok("con")),
        Box::new(StubAgent::ok("synth")),
    ];
    let mut c = ctx();
    let r = run_debate(&agents, &mut c, 1).await;
    // Failed pro agent is now included in results (was previously dropped)
    assert_eq!(r.len(), 3);
    assert_eq!(r[0].status, AgentStatus::Failed);
    assert!(r[0].reasoning.is_some(), "Failed agent must have reasoning");
}

#[tokio::test]
async fn debate_synthesizer_findings_added_to_context() {
    let synth = StubAgent::ok("synth")
        .with_finding(finding("CWE-22"))
        .with_finding(finding("CWE-352"));
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::ok("pro")),
        Box::new(StubAgent::ok("con")),
        Box::new(synth),
    ];
    let mut c = ctx();
    run_debate(&agents, &mut c, 1).await;
    assert_eq!(c.findings.len(), 2);
}

// ---------------- swarm ----------------

#[tokio::test]
async fn swarm_runs_all_agents_in_parallel() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-1"));
    let a2 = StubAgent::ok("a2").with_finding(finding("CWE-2"));
    let a3 = StubAgent::ok("a3").with_finding(finding("CWE-3"));
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1), Box::new(a2), Box::new(a3)];
    let mut c = ctx();
    let r = run_swarm(&agents, &mut c).await;
    assert_eq!(r.len(), 3);
    assert_eq!(c.findings.len(), 3);
}

#[tokio::test]
async fn swarm_failed_agent_yields_failed_status() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::ok("a1")),
        Box::new(StubAgent::failing("a2")),
    ];
    let mut c = ctx();
    let r = run_swarm(&agents, &mut c).await;
    assert_eq!(r.len(), 2);
    let failed: Vec<_> = r
        .iter()
        .filter(|x| x.status == AgentStatus::Failed)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].agent_name, "a2");
}

#[tokio::test]
async fn swarm_empty_agents_returns_empty() {
    let agents: Vec<Box<dyn Agent>> = vec![];
    let mut c = ctx();
    let r = run_swarm(&agents, &mut c).await;
    assert!(r.is_empty());
    assert!(c.findings.is_empty());
}

// ---------------- hierarchical ----------------

#[tokio::test]
async fn hierarchical_empty_returns_empty() {
    let agents: Vec<Box<dyn Agent>> = vec![];
    let mut c = ctx();
    let r = run_hierarchical(&agents, &mut c).await;
    assert!(r.is_empty());
}

#[tokio::test]
async fn hierarchical_lead_assessment_recorded() {
    let lead = StubAgent::ok("lead").with_reasoning("focus on storage");
    let s1 = StubAgent::ok("s1").with_finding(finding("CWE-200"));
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(lead), Box::new(s1)];
    let mut c = ctx();
    let r = run_hierarchical(&agents, &mut c).await;
    assert_eq!(r.len(), 2);
    assert_eq!(
        c.metadata.get("lead_assessment").map(String::as_str),
        Some("focus on storage")
    );
    assert_eq!(c.findings.len(), 1);
}

#[tokio::test]
async fn hierarchical_specialist_failure_included() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(StubAgent::ok("lead")),
        Box::new(StubAgent::failing("s1")),
        Box::new(StubAgent::ok("s2")),
    ];
    let mut c = ctx();
    let r = run_hierarchical(&agents, &mut c).await;
    // Failed specialist is now included (was previously dropped)
    assert_eq!(r.len(), 3);
    assert_eq!(r[1].status, AgentStatus::Failed);
    assert!(
        r[1].reasoning.is_some(),
        "Failed specialist must have reasoning"
    );
}

// ---------------- mapreduce ----------------

#[tokio::test]
async fn mapreduce_falls_back_to_pipeline_when_no_resource_groups() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-1"));
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1)];
    let mut c = ctx();
    assert!(c.resource_groups.is_empty());
    let r = run_mapreduce(&agents, &mut c).await;
    assert_eq!(r.len(), 1);
    assert_eq!(c.findings.len(), 1);
}

#[tokio::test]
async fn mapreduce_runs_per_partition() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-1"));
    let count = a1.call_count.clone();
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1)];
    let mut c = ctx();
    c.resource_groups = vec!["rg-a".into(), "rg-b".into()];
    c.resources.push(azure_resource("sa1", "rg-a"));
    c.resources.push(azure_resource("sa2", "rg-b"));
    let r = run_mapreduce(&agents, &mut c).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(r.len(), 2);
    assert_eq!(c.findings.len(), 2);
}

#[tokio::test]
async fn mapreduce_captures_failed_agents() {
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(StubAgent::failing("a1"))];
    let mut c = ctx();
    c.resource_groups = vec!["rg-a".into()];
    let r = run_mapreduce(&agents, &mut c).await;
    // Failed agents are now included in results (was previously empty)
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].status, AgentStatus::Failed);
    assert!(r[0].reasoning.is_some());
}

// ---------------- consensus ----------------

#[tokio::test]
async fn consensus_delegates_to_swarm() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-77"));
    let a2 = StubAgent::ok("a2").with_finding(finding("CWE-78"));
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1), Box::new(a2)];
    let mut c = ctx();
    let r = run_consensus(&agents, &mut c).await;
    assert_eq!(r.len(), 2);
    assert_eq!(c.findings.len(), 2);
}

// ---------------- iterative ----------------

#[tokio::test]
async fn iterative_converges_when_no_new_findings() {
    let a1 = StubAgent::ok("a1");
    let count = a1.call_count.clone();
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1)];
    let mut c = ctx();
    let r = run_iterative(&agents, &mut c, 5, 0.0).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(r.len(), 1);
}

#[tokio::test]
async fn iterative_runs_max_iter_when_findings_grow() {
    let a1 = StubAgent::ok("a1").with_finding(finding("CWE-89"));
    let count = a1.call_count.clone();
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1)];
    let mut c = ctx();
    let r = run_iterative(&agents, &mut c, 3, 0.0).await;
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(r.len(), 3);
    assert_eq!(c.findings.len(), 3);
}

#[tokio::test]
async fn iterative_records_iteration_metadata() {
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(StubAgent::ok("a"))];
    let mut c = ctx();
    run_iterative(&agents, &mut c, 1, 0.0).await;
    assert_eq!(c.metadata.get("iteration").map(String::as_str), Some("0"));
}
