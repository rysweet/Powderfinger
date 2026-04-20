//! Tutorial doc-test: verifies every `$PF <subcommand>` invocation in the
//! all-features tutorial responds to `--help` with exit code 0.
//!
//! This catches subcommand renames, removed commands, and broken clap
//! definitions without needing Azure credentials or Terraform.

use assert_cmd::Command;
use std::collections::BTreeSet;
use std::path::Path;

/// Parse the tutorial markdown and extract unique subcommand chains from
/// lines matching `$PF <subcommand> [<subcommand2>] ...`.
///
/// Returns deduplicated subcommand prefixes, e.g. `["cwe-coverage"]`,
/// `["scenario", "list"]`, `["investigate", "run"]`.
fn extract_subcommands(markdown: &str) -> Vec<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();

    for line in markdown.lines() {
        let trimmed = line.trim();
        // Strip trailing shell comments before matching.
        let no_comment = match trimmed.find('#') {
            Some(pos) => trimmed[..pos].trim_end(),
            None => trimmed,
        };

        // Match lines starting with `$PF ` (inside code blocks)
        let rest = match no_comment.strip_prefix("$PF ") {
            Some(r) => r,
            None => continue,
        };

        // Also match inline backtick references like `$PF gym all --max 12`
        // The strip_prefix above already handles bare lines; inline refs in
        // prose are not inside code fences so they won't start at column 0
        // after trim — skip those to avoid duplicates from prose mentions.

        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        // Walk tokens to find the subcommand prefix (everything before the
        // first flag, argument that looks like a path/variable, or pipe).
        let mut subcmd: Vec<String> = Vec::new();
        for tok in &tokens {
            if tok.starts_with('-')       // flag
                || tok.starts_with('"')   // quoted arg
                || tok.starts_with('$')   // shell variable
                || tok.starts_with('<')   // placeholder
                || tok.contains('/')      // path
                || tok.contains('.')      // file
                || *tok == "|"
            // pipe
            {
                break;
            }
            subcmd.push(tok.to_string());
        }

        if subcmd.is_empty() {
            continue;
        }

        let key = subcmd.join(" ");
        if seen.insert(key) {
            result.push(subcmd);
        }
    }

    result
}

#[test]
fn tutorial_subcommands_respond_to_help() {
    let tutorial_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("docs/tutorials/all-features-end-to-end.md");

    let markdown = std::fs::read_to_string(&tutorial_path).unwrap_or_else(|e| {
        panic!(
            "failed to read tutorial at {}: {e}",
            tutorial_path.display()
        )
    });

    let subcmds = extract_subcommands(&markdown);
    assert!(
        subcmds.len() >= 10,
        "expected at least 10 unique subcommands in tutorial, got {}",
        subcmds.len()
    );

    let mut failures: Vec<String> = Vec::new();

    for subcmd in &subcmds {
        let mut cmd = Command::cargo_bin("powderfinger").expect("binary not found");
        for token in subcmd {
            cmd.arg(token);
        }
        cmd.arg("--help");

        let output = cmd.output().expect("failed to execute");
        if !output.status.success() {
            failures.push(format!(
                "powderfinger {} --help => exit code {:?}\nstderr: {}",
                subcmd.join(" "),
                output.status.code(),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "the following subcommands failed --help:\n\n{}",
        failures.join("\n\n")
    );
}

#[test]
fn extract_subcommands_parses_correctly() {
    let sample = r#"
```bash
$PF cwe-coverage | head -8
```

```bash
$PF scenario list
```

```bash
$PF scenario run owasp-top10 --output-dir ./owasp
```

```bash
$PF investigate run "$TENANT" --subscription "$SUB"
```

```bash
$PF gym level 1
```
"#;

    let subcmds = extract_subcommands(sample);
    let keys: Vec<String> = subcmds.iter().map(|s| s.join(" ")).collect();

    assert!(keys.contains(&"cwe-coverage".to_string()));
    assert!(keys.contains(&"scenario list".to_string()));
    assert!(keys.contains(&"scenario run owasp-top10".to_string()));
    assert!(keys.contains(&"investigate run".to_string()));
    assert!(keys.contains(&"gym level 1".to_string()));
    assert_eq!(subcmds.len(), 5);
}
