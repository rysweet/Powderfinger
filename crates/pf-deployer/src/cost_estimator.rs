//! Pre-flight cost estimator.
//!
//! Counts resources from either:
//!   * `terraform show -json` plan output, or
//!   * raw HCL text (fallback when no plan is available)
//!
//! then multiplies by the static [`crate::pricing`] table and returns
//! an estimated monthly USD figure with a 20% safety buffer.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

use crate::pricing::{DEFAULT_PRICE, pricing_table};

/// Safety buffer multiplier applied to the raw estimate.
pub const COST_BUFFER: f64 = 1.20;

#[derive(Error, Debug)]
pub enum CostError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid terraform plan JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("No terraform sources found at {0}")]
    NoSources(String),
}

/// A single line item in a cost estimate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostLine {
    pub resource_type: String,
    pub logical: String,
    pub count: usize,
    pub unit_monthly_usd: f64,
    pub subtotal_monthly_usd: f64,
    pub note: String,
}

/// Outcome of an estimation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostEstimate {
    /// Per-resource-type line items (sorted by subtotal desc).
    pub lines: Vec<CostLine>,
    /// Sum of all line subtotals, before buffer.
    pub base_monthly_usd: f64,
    /// Safety buffer applied (e.g. 1.20 = +20%).
    pub buffer: f64,
    /// Final estimate = `base_monthly_usd * buffer`, rounded to cents.
    pub estimated_monthly_usd: f64,
    /// Source: "plan-json" or "hcl".
    pub source: String,
    /// Resource types encountered that weren't in the pricing table.
    pub unknown_resource_types: Vec<String>,
}

impl CostEstimate {
    /// True when the estimate is over `max_usd`.
    pub fn exceeds(&self, max_usd: f64) -> bool {
        self.estimated_monthly_usd > max_usd
    }

    /// Human-readable summary table.
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        out.push_str("╔══ Pre-flight Cost Estimate ══╗\n");
        out.push_str(&format!("║ Source: {}\n", self.source));
        out.push_str(&format!("║ Resource types: {}\n", self.lines.len()));
        out.push_str("╠════════════════════════════════╣\n");
        for l in &self.lines {
            out.push_str(&format!(
                "║ {:<38} x{:>2}  ${:>8.2}/mo  ({})\n",
                l.resource_type, l.count, l.subtotal_monthly_usd, l.note
            ));
        }
        out.push_str("╠════════════════════════════════╣\n");
        out.push_str(&format!("║ Base:     ${:.2}/mo\n", self.base_monthly_usd));
        out.push_str(&format!(
            "║ Buffer:   x{:.2} (+{:.0}%)\n",
            self.buffer,
            (self.buffer - 1.0) * 100.0
        ));
        out.push_str(&format!(
            "║ ESTIMATE: ${:.2}/mo (approximate)\n",
            self.estimated_monthly_usd
        ));
        out.push_str("╚════════════════════════════════╝\n");
        if !self.unknown_resource_types.is_empty() {
            out.push_str(&format!(
                "  ⚠ Unknown resource types (default price applied): {}\n",
                self.unknown_resource_types.join(", ")
            ));
        }
        out.push_str("  Note: prices are approximate list prices from Azure retail docs.\n");
        out
    }
}

/// Counts of resource types in a plan/HCL.
type CountMap = BTreeMap<String, usize>;

/// Public entrypoint: estimate cost for a directory. Prefers `plan.json`
/// in the directory if present; otherwise scans `*.tf` files.
pub fn estimate_for_dir(dir: &Path) -> Result<CostEstimate, CostError> {
    let plan_json = dir.join("plan.json");
    if plan_json.is_file() {
        let text = std::fs::read_to_string(&plan_json)?;
        return estimate_from_plan_json(&text);
    }
    let mut hcl = String::new();
    if !dir.is_dir() {
        return Err(CostError::NoSources(dir.display().to_string()));
    }
    for entry in std::fs::read_dir(dir)? {
        let e = entry?;
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("tf") {
            hcl.push_str(&std::fs::read_to_string(&p)?);
            hcl.push('\n');
        }
    }
    if hcl.trim().is_empty() {
        return Err(CostError::NoSources(dir.display().to_string()));
    }
    estimate_from_hcl(&hcl)
}

/// Estimate cost from a `terraform show -json` plan payload.
pub fn estimate_from_plan_json(text: &str) -> Result<CostEstimate, CostError> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    let mut counts: CountMap = BTreeMap::new();
    collect_from_plan_json(&v, &mut counts);
    Ok(build_estimate(counts, "plan-json"))
}

/// Estimate cost directly from HCL source text (concatenation of `*.tf`).
pub fn estimate_from_hcl(hcl: &str) -> Result<CostEstimate, CostError> {
    let counts = count_hcl_resources(hcl);
    Ok(build_estimate(counts, "hcl"))
}

/// Walk a terraform plan JSON tree, counting resource types from
/// `planned_values.root_module` and nested `child_modules`.
fn collect_from_plan_json(v: &serde_json::Value, counts: &mut CountMap) {
    if let Some(pv) = v.get("planned_values").and_then(|x| x.get("root_module")) {
        walk_module(pv, counts);
    }
    // Some fixtures nest at `values.root_module` (state form); support both.
    if let Some(pv) = v.get("values").and_then(|x| x.get("root_module")) {
        walk_module(pv, counts);
    }
    // Or already-flat `root_module`.
    if let Some(pv) = v.get("root_module") {
        walk_module(pv, counts);
    }
}

fn walk_module(module: &serde_json::Value, counts: &mut CountMap) {
    if let Some(resources) = module.get("resources").and_then(|r| r.as_array()) {
        for r in resources {
            if let Some(t) = r.get("type").and_then(|s| s.as_str()) {
                let mode = r.get("mode").and_then(|s| s.as_str()).unwrap_or("managed");
                if mode == "managed" {
                    *counts.entry(t.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    if let Some(children) = module.get("child_modules").and_then(|c| c.as_array()) {
        for child in children {
            walk_module(child, counts);
        }
    }
}

/// Count `resource "<type>" "<name>" { ... }` declarations in raw HCL.
/// Line comments (`#` or `//`) and `/* */` blocks are stripped first.
fn count_hcl_resources(hcl: &str) -> CountMap {
    let cleaned = strip_comments(hcl);
    let mut counts: CountMap = BTreeMap::new();
    for line in cleaned.lines() {
        let t = line.trim_start();
        if !t.starts_with("resource") {
            continue;
        }
        // Expect: resource "TYPE" "NAME" {
        let after = match t.strip_prefix("resource") {
            Some(s) => s.trim_start(),
            None => continue,
        };
        let mut chars = after.chars();
        if chars.next() != Some('"') {
            continue;
        }
        let rest: String = chars.collect();
        let Some(end) = rest.find('"') else { continue };
        let rtype = &rest[..end];
        if rtype.is_empty() {
            continue;
        }
        *counts.entry(rtype.to_string()).or_insert(0) += 1;
    }
    counts
}

fn strip_comments(hcl: &str) -> String {
    let mut out = String::with_capacity(hcl.len());
    let mut in_block = false;
    let mut iter = hcl.chars().peekable();
    while let Some(c) = iter.next() {
        if in_block {
            if c == '*' && iter.peek() == Some(&'/') {
                iter.next();
                in_block = false;
            }
            continue;
        }
        if c == '/' && iter.peek() == Some(&'*') {
            iter.next();
            in_block = true;
            continue;
        }
        if (c == '#') || (c == '/' && iter.peek() == Some(&'/')) {
            if c == '/' {
                iter.next();
            }
            for c2 in iter.by_ref() {
                if c2 == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn build_estimate(counts: CountMap, source: &str) -> CostEstimate {
    let table = pricing_table();
    let mut lines: Vec<CostLine> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for (rtype, count) in counts {
        let (price, known) = match table.get(rtype.as_str()) {
            Some(p) => (p.clone(), true),
            None => (DEFAULT_PRICE.clone(), false),
        };
        if !known {
            unknown.push(rtype.clone());
        }
        let subtotal = price.monthly_usd * count as f64;
        lines.push(CostLine {
            resource_type: rtype,
            logical: price.logical.to_string(),
            count,
            unit_monthly_usd: round2(price.monthly_usd),
            subtotal_monthly_usd: round2(subtotal),
            note: price.note.to_string(),
        });
    }
    lines.sort_by(|a, b| {
        b.subtotal_monthly_usd
            .partial_cmp(&a.subtotal_monthly_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.resource_type.cmp(&b.resource_type))
    });
    let base: f64 = lines.iter().map(|l| l.subtotal_monthly_usd).sum();
    let estimated = round2(base * COST_BUFFER);
    CostEstimate {
        lines,
        base_monthly_usd: round2(base),
        buffer: COST_BUFFER,
        estimated_monthly_usd: estimated,
        source: source.to_string(),
        unknown_resource_types: unknown,
    }
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[cfg(test)]
#[path = "cost_estimator_tests.rs"]
mod tests;
