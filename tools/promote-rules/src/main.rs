//! `promote-rules` — build-time generator that promotes every
//! `pf-investigate` scanner rule into a per-CWE agent card under
//! `agents/generated/<cwe-id>.md`.
//!
//! Output is deterministic (rules grouped by CWE, stable ordering
//! inside every card) so repeated runs produce no diff unless rules
//! themselves change.
//!
//! Usage:
//!     cargo run -p promote-rules -- [--out DIR]
//!
//! Default output directory is `agents/generated/` relative to the
//! current working directory (expected to be the repo root).

use pf_investigate::scanner::{PropertyCheck, ScanRule};
use pf_investigate::scanner_rules::default_rules;
use pf_types::weakness::Severity;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs, process};

fn main() {
    let out_dir = parse_out_dir(env::args().skip(1));
    match run(&out_dir) {
        Ok(count) => {
            println!(
                "promote-rules: wrote {count} agent card(s) to {}",
                out_dir.display()
            );
        }
        Err(e) => {
            eprintln!("promote-rules: {e}");
            process::exit(1);
        }
    }
}

fn parse_out_dir<I: Iterator<Item = String>>(mut args: I) -> PathBuf {
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" | "-o" => {
                if let Some(path) = args.next() {
                    return PathBuf::from(path);
                }
            }
            "--help" | "-h" => {
                eprintln!("usage: promote-rules [--out DIR]");
                process::exit(0);
            }
            _ => {}
        }
    }
    PathBuf::from("agents/generated")
}

fn run(out_dir: &Path) -> Result<usize, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;

    let rules = default_rules();
    let grouped = group_by_cwe(&rules);

    for (cwe, rules_for_cwe) in &grouped {
        let md = render_card(cwe, rules_for_cwe);
        let path = out_dir.join(format!("{}.md", cwe.to_lowercase()));
        fs::write(&path, md).map_err(|e| format!("write {}: {e}", path.display()))?;
    }

    let index = render_index(&grouped);
    let index_path = out_dir.join("INDEX.md");
    fs::write(&index_path, index).map_err(|e| format!("write {}: {e}", index_path.display()))?;

    Ok(grouped.len())
}

/// Group rules by CWE id. Returns a `BTreeMap` so output order is
/// deterministic and sorted by CWE id.
fn group_by_cwe<'a>(rules: &'a [ScanRule]) -> BTreeMap<&'a str, Vec<&'a ScanRule>> {
    let mut map: BTreeMap<&'a str, Vec<&'a ScanRule>> = BTreeMap::new();
    for rule in rules {
        map.entry(rule.cwe_id).or_default().push(rule);
    }
    for list in map.values_mut() {
        list.sort_by(|a, b| a.title.cmp(b.title));
    }
    map
}

fn render_card(cwe: &str, rules: &[&ScanRule]) -> String {
    let max_sev = rules
        .iter()
        .map(|r| r.severity.clone())
        .max_by_key(severity_rank)
        .unwrap_or(Severity::Low);

    let mut resources: Vec<&str> = rules
        .iter()
        .flat_map(|r| r.resource_type_patterns.iter().copied())
        .collect();
    resources.sort();
    resources.dedup();

    let cwe_lower = cwe.to_lowercase();
    let cwe_num = cwe.trim_start_matches("CWE-");
    let name = format!("{cwe_lower}-investigator");

    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("role: \"{cwe} Investigator\"\n"));
    out.push_str("model: claude-sonnet-4\n");
    out.push_str("temperature: 0.2\n");
    out.push_str("max_tokens: 4096\n");
    out.push_str("tools:\n  - azure\nteam: generated\n");
    out.push_str(&format!("cwe: {cwe}\n"));
    out.push_str(&format!("severity: {:?}\n", max_sev));
    out.push_str(&format!(
        "generated_from: {} scanner rule(s)\n",
        rules.len()
    ));
    out.push_str("---\n\n");

    out.push_str(&format!("# {cwe} Investigator ({name})\n\n"));
    out.push_str(
        "> Auto-promoted from `pf-investigate` scanner rules. \
         Do not edit by hand — see `agents/generated/README.md` to regenerate.\n\n",
    );
    out.push_str("## Role\n");
    out.push_str(&format!(
        "You are an Azure security investigation specialist for **{cwe}**. \
         Your job is to confirm or refute the presence of this weakness in \
         the target tenant, gather evidence via the `azure` tool, and emit \
         structured findings.\n\n"
    ));

    out.push_str("## CWE\n");
    out.push_str(&format!(
        "- **ID:** {cwe} ([MITRE](https://cwe.mitre.org/data/definitions/{cwe_num}.html))\n"
    ));
    out.push_str(&format!("- **Max Severity Observed:** {:?}\n\n", max_sev));

    out.push_str("## Azure Resources to Inspect\n");
    if resources.is_empty() {
        out.push_str("- _(no resource-type hints; inspect broadly)_\n\n");
    } else {
        for r in &resources {
            out.push_str(&format!("- `{r}`\n"));
        }
        out.push('\n');
    }

    out.push_str("## Signals to Check\n");
    out.push_str(
        "For each resource above, evaluate the following property-level \
         signals. A signal is considered \"vulnerable\" when the actual \
         value matches the pattern under **Vulnerable when**.\n\n",
    );
    for (i, rule) in rules.iter().enumerate() {
        out.push_str(&format!(
            "### {}. {} ({:?})\n",
            i + 1,
            rule.title,
            rule.severity
        ));
        out.push_str(&format!("- **Description:** {}\n", rule.description));
        out.push_str("- **Applies to:**");
        for r in rule.resource_type_patterns {
            out.push_str(&format!(" `{r}`"));
        }
        out.push('\n');
        out.push_str(&format!(
            "- **Vulnerable when:** {}\n",
            describe_check(&rule.check)
        ));
        if let Some(rem) = rule.remediation {
            out.push_str(&format!("- **Remediation:** {rem}\n"));
        }
        out.push('\n');
    }

    out.push_str("## Confirmation Steps\n");
    out.push_str(
        "1. Call `azure` tool with `action=list_resources` to enumerate \
         candidate resources matching any of the types listed above.\n\
         2. For each candidate, fetch its properties (\
         `action=get_properties`).\n\
         3. Evaluate every **Vulnerable when** clause against the \
         observed properties.\n\
         4. For each match, emit a finding in the JSON output format, \
         citing the exact property value as `evidence`.\n\
         5. If no candidate resources exist, emit nothing — do not \
         fabricate findings.\n\n",
    );

    out.push_str("## Links\n");
    out.push_str(&format!(
        "- Catalog: `templates/{cwe_lower}/` (if present)\n\
         - Terrain rule: `crates/pf-investigate/src/scanner_rules*.rs` \
         (source of truth for these signals)\n\
         - CWE upstream: <https://cwe.mitre.org/data/definitions/{cwe_num}.html>\n\n"
    ));

    out.push_str("## Output Format\n");
    out.push_str(
        "Emit findings as a JSON array of objects with fields \
         `cwe_id`, `title`, `description`, `severity`, `resource_id`, \
         `resource_type`, `evidence`, `remediation`, `confidence`. \
         Use the signal titles above verbatim for `title`.\n",
    );

    out
}

fn render_index(grouped: &BTreeMap<&str, Vec<&ScanRule>>) -> String {
    let mut out = String::new();
    out.push_str("# Generated Investigation Agent Cards\n\n");
    out.push_str(&format!(
        "This directory contains **{}** auto-generated agent cards, \
         one per CWE currently covered by the `pf-investigate` scanner.\n\n",
        grouped.len()
    ));
    out.push_str("| CWE | Rules | Max Severity | Card |\n");
    out.push_str("|---|---|---|---|\n");
    for (cwe, rules) in grouped {
        let max_sev = rules
            .iter()
            .map(|r| r.severity.clone())
            .max_by_key(severity_rank)
            .unwrap_or(Severity::Low);
        let cwe_lower = cwe.to_lowercase();
        out.push_str(&format!(
            "| {cwe} | {} | {:?} | [`{cwe_lower}.md`](./{cwe_lower}.md) |\n",
            rules.len(),
            max_sev
        ));
    }
    out.push('\n');
    out
}

fn describe_check(check: &PropertyCheck) -> String {
    match check {
        PropertyCheck::Equals { key, expected } => {
            let want = serde_json::to_string(expected).unwrap_or_else(|_| "<expected>".into());
            format!("property `{key}` is **not** equal to `{want}`")
        }
        PropertyCheck::MinNumeric { key, min } => {
            format!("property `{key}` is numerically `< {min}`")
        }
        PropertyCheck::MustExist { key } => {
            format!("property `{key}` is missing from the resource")
        }
        PropertyCheck::CredentialPattern => {
            "any string-valued property contains a credential-like pattern \
             (API key, connection string, PEM block, etc.)"
                .into()
        }
        PropertyCheck::Custom(_) => {
            "a custom predicate implemented in `pf-investigate` scanner rules matches \
             (see the rule's source file for details)"
                .into()
        }
    }
}

fn severity_rank(sev: &Severity) -> u8 {
    match sev {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_produces_card_per_cwe() {
        let rules = default_rules();
        let grouped = group_by_cwe(&rules);
        assert!(
            grouped.len() >= 200,
            "expected ≥200 CWEs, got {}",
            grouped.len()
        );

        for (cwe, list) in &grouped {
            assert!(cwe.starts_with("CWE-"), "bad cwe id: {cwe}");
            let md = render_card(cwe, list);
            assert!(md.contains("## Signals to Check"));
            assert!(md.contains("## Confirmation Steps"));
            assert!(md.contains(cwe));
        }
    }

    #[test]
    fn describe_check_variants() {
        let eq = PropertyCheck::Equals {
            key: "enabled".into(),
            expected: serde_json::Value::Bool(true),
        };
        assert!(describe_check(&eq).contains("enabled"));
        let min = PropertyCheck::MinNumeric {
            key: "days".into(),
            min: 7.0,
        };
        assert!(describe_check(&min).contains("days"));
        let must = PropertyCheck::MustExist { key: "tls".into() };
        assert!(describe_check(&must).contains("missing"));
        assert!(describe_check(&PropertyCheck::CredentialPattern).contains("credential"));
    }
}
