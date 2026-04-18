//! Pretty-printing for scenario packs (used by `scenario info`).
//!
//! Split out of `scenario_pack_loader` to keep that module under the
//! 400-line workspace limit.

use crate::scenario_packs::ScenarioPack;

pub(crate) fn print_pack(p: &ScenarioPack) {
    println!("name:        {}", p.name);
    if let Some(v) = &p.version {
        println!("version:     {v}");
    }
    println!("source:      {:?}", p.source);
    println!("description: {}", p.description);
    if let Some(a) = &p.author {
        println!("author:      {a}");
    }
    println!("cwes ({}):", p.cwe_ids.len());
    for c in &p.cwe_ids {
        println!("  - {c}");
    }
    if let Some(n) = &p.setup_notes {
        println!("setup_notes:\n{}", indent(n, "  "));
    }
    if !p.post_deploy_checks.is_empty() {
        println!("post_deploy_checks:");
        for c in &p.post_deploy_checks {
            println!("  - {c}");
        }
    }
}

fn indent(s: &str, prefix: &str) -> String {
    s.lines()
        .map(|l| format!("{prefix}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}
