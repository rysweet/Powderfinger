//! `powderfinger remediate propose <CWE>` — LLM-driven remediation template
//! proposer for CWEs not yet covered by `plan_remediation`.
//!
//! Algorithm:
//!   1. Look up the target CWE in the embedded graph + terrain rules.
//!   2. Score every CWE that already has a known remediation template by
//!      category match (+3) and Azure-resource overlap (+1 per type), keep
//!      top-3 exemplars.
//!   3. Render a prompt containing the target terrain rule + the exemplars'
//!      HCL, ask RustyClawd for a new `remediation.tf` body.
//!   4. Write the result to `crates/pf-workflow/src/remediation_proposals/<CWE>.tf`
//!      and print it (or open `$EDITOR`) for review.

use anyhow::{Context, Result, anyhow};
use pf_agent::context::Finding;
use pf_agent::executor::build_rustyclawd_client;
use pf_cwe::embedded_catalog;
use pf_cwe::types::CweEntry;
use pf_types::weakness::Severity;
use pf_workflow::remediation::plan_remediation;
use rustyclawd_core::client::types::Message;
use rustyclawd_core::client::{Client, CreateMessageRequest};
use std::path::{Path, PathBuf};

/// Known CWE → canonical resource type used to probe `plan_remediation`.
/// The pairs mirror the hardcoded branches in `pf_workflow::remediation`.
pub(crate) const COVERED_PROBES: &[(&str, &str)] = &[
    ("CWE-22", "Microsoft.Storage/storageAccounts"),
    ("CWE-79", "Microsoft.Web/sites"),
    ("CWE-89", "Microsoft.Sql/servers"),
    ("CWE-200", "Microsoft.Monitor/diagnosticSettings"),
    ("CWE-284", "Microsoft.Storage/storageAccounts"),
    ("CWE-311", "Microsoft.Sql/servers"),
    ("CWE-319", "Microsoft.Web/sites"),
    ("CWE-326", "Microsoft.Storage/storageAccounts"),
    ("CWE-327", "Microsoft.Web/sites"),
    ("CWE-693", "Microsoft.KeyVault/vaults"),
];

/// A CWE that already has a working remediation template, with its canonical HCL.
#[derive(Debug, Clone)]
pub struct Exemplar {
    pub cwe_id: String,
    pub resource_type: String,
    pub hcl: String,
}

fn probe_finding(cwe: &str, rt: &str) -> Finding {
    Finding {
        id: format!("probe-{cwe}"),
        cwe_id: cwe.into(),
        title: format!("{cwe} probe"),
        description: String::new(),
        severity: Severity::Low,
        resource_id: String::new(),
        resource_type: rt.into(),
        evidence: String::new(),
        remediation: None,
        confidence: 1.0,
        agent_name: "proposer".into(),
    }
}

/// Discover exemplars: CWEs where `plan_remediation` returns non-empty HCL.
pub fn discover_exemplars() -> Vec<Exemplar> {
    COVERED_PROBES
        .iter()
        .filter_map(|(cwe, rt)| {
            let f = probe_finding(cwe, rt);
            plan_remediation(&f)
                .and_then(|p| p.terraform_fix)
                .filter(|h| !h.trim().is_empty())
                .map(|hcl| Exemplar {
                    cwe_id: (*cwe).into(),
                    resource_type: (*rt).into(),
                    hcl,
                })
        })
        .collect()
}

/// Score a candidate exemplar against the target CWE's metadata.
pub fn similarity_score(target: &CweEntry, exemplar: &CweEntry) -> i32 {
    let mut score = 0;
    if let (Some(a), Some(b)) = (&target.category, &exemplar.category)
        && a.eq_ignore_ascii_case(b)
    {
        score += 3;
    }
    let rt_target: std::collections::HashSet<String> = target
        .azure_resources
        .iter()
        .map(|s| s.to_lowercase())
        .collect();
    for rt in &exemplar.azure_resources {
        if rt_target.contains(&rt.to_lowercase()) {
            score += 1;
        }
    }
    // Parent/child bonus.
    if exemplar.parent_id.as_deref() == Some(target.id.as_str())
        || target.parent_id.as_deref() == Some(exemplar.id.as_str())
    {
        score += 2;
    }
    score
}

/// Pick up to N exemplars most similar to the target CWE.
pub fn rank_exemplars(
    target: &CweEntry,
    pool: &[Exemplar],
    catalog: &pf_cwe::CweCatalog,
    n: usize,
) -> Vec<Exemplar> {
    let mut scored: Vec<(i32, &Exemplar)> = pool
        .iter()
        .filter(|e| e.cwe_id != target.id)
        .map(|e| {
            let s = catalog
                .get(&e.cwe_id)
                .map(|ex| similarity_score(target, ex))
                .unwrap_or(0);
            (s, e)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cwe_id.cmp(&b.1.cwe_id)));
    scored.into_iter().take(n).map(|(_, e)| e.clone()).collect()
}

/// Build the LLM prompt from exemplars + target terrain context.
pub fn build_prompt(target: &CweEntry, exemplars: &[Exemplar]) -> String {
    let mut p = String::new();
    p.push_str("You are a Terraform remediation expert for Azure.\n");
    p.push_str(
        "Given a target CWE without an existing remediation template, \
                propose a minimal `remediation.tf` HCL snippet that resolves the \
                weakness on the relevant Azure resource(s). Use azurerm provider. \
                Return ONLY the HCL, wrapped in a single ```hcl code block.\n\n",
    );
    p.push_str(&format!(
        "## Target CWE\n- id: {}\n- name: {}\n",
        target.id, target.name
    ));
    p.push_str(&format!("- description: {}\n", target.description));
    if let Some(cat) = &target.category {
        p.push_str(&format!("- category: {cat}\n"));
    }
    if !target.azure_resources.is_empty() {
        p.push_str(&format!(
            "- azure_resources: {}\n",
            target.azure_resources.join(", ")
        ));
    }
    if let Some(rule) = pf_terrain::rules::rule_for_cwe(&target.id) {
        p.push_str(&format!("- terrain_rule: {}\n", rule.description));
        if !rule.misconfig_descriptions.is_empty() {
            p.push_str(&format!(
                "- misconfigs: {}\n",
                rule.misconfig_descriptions.join("; ")
            ));
        }
    }
    p.push_str("\n## Exemplars (already-working templates)\n");
    for ex in exemplars {
        p.push_str(&format!(
            "### {} on {}\n```hcl\n{}\n```\n",
            ex.cwe_id, ex.resource_type, ex.hcl
        ));
    }
    p.push_str(
        "\nNow produce the remediation.tf snippet for the target CWE. \
         Only output the ```hcl code block.\n",
    );
    p
}

/// Extract HCL from a fenced ```hcl ... ``` block (or ```terraform / ```).
/// Falls back to the raw text when no fence is present.
pub fn extract_hcl(text: &str) -> String {
    let t = text.trim();
    let lower = t.to_lowercase();
    let fences = ["```hcl", "```terraform", "```"];
    for f in fences {
        if let Some(start) = lower.find(f) {
            let after = &t[start + f.len()..];
            if let Some(end) = after.find("```") {
                return after[..end].trim_matches('\n').to_string();
            }
        }
    }
    t.to_string()
}

/// Call RustyClawd and return the raw response text.
async fn call_llm(client: &Client, prompt: String) -> Result<String> {
    let model = std::env::var("POWDERFINGER_MODEL").unwrap_or_else(|_| "claude-sonnet-4".into());
    let mut req = CreateMessageRequest::new(&model, vec![Message::user(&prompt)], 2048);
    req.system = Some("You output terse, correct Terraform HCL using the azurerm provider.".into());
    req.temperature = Some(0.2);
    let resp = client
        .create_message(req)
        .await
        .map_err(|e| anyhow!("rustyclawd call failed: {e}"))?;
    let mut out = String::new();
    for block in &resp.content {
        if let rustyclawd_core::client::types::ContentBlock::Text { text } = block {
            out.push_str(text);
        }
    }
    Ok(out)
}

/// Default destination for generated proposals.
pub fn default_output_path(cwe_id: &str) -> PathBuf {
    Path::new("crates/pf-workflow/src/remediation_proposals").join(format!("{cwe_id}.tf"))
}

fn validate_cwe_id(cwe: &str) -> Result<()> {
    if !cwe.starts_with("CWE-") {
        anyhow::bail!("expected CWE-<number>, got {cwe}");
    }
    if !cwe[4..].chars().all(|c| c.is_ascii_digit()) {
        anyhow::bail!("CWE id must be numeric after 'CWE-'");
    }
    Ok(())
}

fn maybe_open_editor(path: &Path) {
    let editor = match std::env::var("EDITOR") {
        Ok(v) if !v.is_empty() => v,
        _ => return,
    };
    match std::process::Command::new(&editor).arg(path).status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!(
                "warning: editor {editor:?} exited with {status} for {}",
                path.display()
            );
        }
        Err(e) => {
            eprintln!(
                "warning: failed to launch editor {editor:?} for {}: {e}",
                path.display()
            );
        }
    }
}

/// Entry point for `powderfinger remediate propose`.
pub async fn run(cwe_id: &str, output: Option<&Path>, open_editor: bool) -> Result<PathBuf> {
    validate_cwe_id(cwe_id)?;
    let catalog = embedded_catalog();
    let target = catalog
        .get(cwe_id)
        .ok_or_else(|| anyhow!("{cwe_id} not found in embedded CWE catalog"))?;

    // Reject CWEs that are already covered.
    if COVERED_PROBES.iter().any(|(c, _)| *c == cwe_id) {
        anyhow::bail!(
            "{cwe_id} already has a hardcoded remediation template; \
             nothing to propose"
        );
    }

    let pool = discover_exemplars();
    let exemplars = rank_exemplars(target, &pool, catalog, 3);
    if exemplars.is_empty() {
        anyhow::bail!("no exemplar templates available to anchor the proposal");
    }

    let prompt = build_prompt(target, &exemplars);

    let client = build_rustyclawd_client()
        .await
        .map_err(|e| anyhow!("LLM client unavailable: {e}"))?;
    let reply = call_llm(&client, prompt).await?;
    let hcl = extract_hcl(&reply);

    let out_path = output
        .map(PathBuf::from)
        .unwrap_or_else(|| default_output_path(cwe_id));
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let header = format!(
        "# Auto-proposed remediation for {cwe_id}.\n\
         # Exemplars: {}\n\
         # REVIEW BEFORE USE.\n\n",
        exemplars
            .iter()
            .map(|e| e.cwe_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    std::fs::write(&out_path, format!("{header}{hcl}\n"))
        .with_context(|| format!("writing {}", out_path.display()))?;

    println!("✔ Proposal written to {}", out_path.display());
    if open_editor {
        maybe_open_editor(&out_path);
    } else {
        println!("---\n{hcl}\n---");
    }
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_cwe::CweCatalog;

    fn catalog_with(a: CweEntry, b: CweEntry) -> CweCatalog {
        let mut c = CweCatalog::new();
        c.insert(a);
        c.insert(b);
        c
    }

    #[test]
    fn discover_exemplars_returns_known_cwes() {
        let ex = discover_exemplars();
        let ids: Vec<&str> = ex.iter().map(|e| e.cwe_id.as_str()).collect();
        assert!(ids.contains(&"CWE-89"));
        assert!(ids.contains(&"CWE-284"));
        // Every exemplar must carry non-empty HCL.
        assert!(ex.iter().all(|e| !e.hcl.trim().is_empty()));
    }

    #[test]
    fn similarity_score_rewards_category_and_resource_overlap() {
        let mut target = CweEntry::new("CWE-100", "x", "y");
        target.category = Some("crypto".into());
        target.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
        let mut ex = CweEntry::new("CWE-326", "x", "y");
        ex.category = Some("crypto".into());
        ex.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
        assert_eq!(similarity_score(&target, &ex), 4);
        let mut unrelated = CweEntry::new("CWE-999", "x", "y");
        unrelated.category = Some("authentication".into());
        assert_eq!(similarity_score(&target, &unrelated), 0);
    }

    #[test]
    fn rank_exemplars_skips_target_and_picks_top_n() {
        let mut target = CweEntry::new("CWE-500", "x", "y");
        target.category = Some("access-control".into());
        target.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
        let mut ex284 = CweEntry::new("CWE-284", "x", "y");
        ex284.category = Some("access-control".into());
        ex284.azure_resources = vec!["Microsoft.Storage/storageAccounts".into()];
        let catalog = catalog_with(target.clone(), ex284);
        let pool = vec![
            Exemplar {
                cwe_id: "CWE-284".into(),
                resource_type: "x".into(),
                hcl: "h".into(),
            },
            Exemplar {
                cwe_id: "CWE-500".into(),
                resource_type: "x".into(),
                hcl: "h".into(),
            },
        ];
        let ranked = rank_exemplars(&target, &pool, &catalog, 3);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].cwe_id, "CWE-284");
    }

    #[test]
    fn extract_hcl_strips_code_fence() {
        let txt = "sure!\n```hcl\nresource \"x\" \"y\" {}\n```\nthanks";
        assert_eq!(extract_hcl(txt), "resource \"x\" \"y\" {}");
        let plain = "resource \"x\" \"y\" {}";
        assert_eq!(extract_hcl(plain), plain);
    }

    #[test]
    fn validate_cwe_id_rejects_bogus() {
        assert!(validate_cwe_id("CWE-89").is_ok());
        assert!(validate_cwe_id("89").is_err());
        assert!(validate_cwe_id("CWE-ABC").is_err());
    }

    #[test]
    fn build_prompt_contains_exemplars_and_target_id() {
        let mut t = CweEntry::new("CWE-100", "Foo", "Bar");
        t.category = Some("crypto".into());
        let ex = vec![Exemplar {
            cwe_id: "CWE-326".into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            hcl: "resource \"demo\" \"d\" {}".into(),
        }];
        let p = build_prompt(&t, &ex);
        assert!(p.contains("CWE-100"));
        assert!(p.contains("CWE-326"));
        assert!(p.contains("resource \"demo\""));
    }

    #[test]
    fn default_output_path_lives_in_workflow_crate() {
        let p = default_output_path("CWE-500");
        assert!(
            p.ends_with("crates/pf-workflow/src/remediation_proposals/CWE-500.tf")
                || p.ends_with("remediation_proposals/CWE-500.tf")
        );
    }
}
