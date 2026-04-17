//! Integration test: generate 5 AWS templates and verify them with
//! `terraform init -backend=false && terraform validate` when the
//! `terraform` binary is available. Skips (with a warning) otherwise.

use std::process::Command;

use pf_terraform::AwsTerraformGenerator;
use pf_terrain::aws;

fn terraform_available() -> bool {
    Command::new("terraform")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn write_template(dir: &std::path::Path, tpl: &pf_types::terraform::TerraformTemplate) {
    std::fs::write(dir.join("providers.tf"), &tpl.providers_tf).unwrap();
    std::fs::write(dir.join("main.tf"), &tpl.main_tf).unwrap();
    if !tpl.variables_tf.is_empty() {
        std::fs::write(dir.join("variables.tf"), &tpl.variables_tf).unwrap();
    }
    if !tpl.outputs_tf.is_empty() {
        std::fs::write(dir.join("outputs.tf"), &tpl.outputs_tf).unwrap();
    }
}

#[test]
fn aws_templates_validate_via_terraform() {
    // Pick 5 diverse CWEs that exercise distinct AWS resource families.
    let picks = ["CWE-22", "CWE-284", "CWE-311", "CWE-319", "CWE-798"];
    let awsg = AwsTerraformGenerator::new();

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut generated = Vec::new();

    for cwe in picks {
        let rule = aws::rule_for_cwe(cwe).unwrap_or_else(|| panic!("rule for {cwe}"));
        let tpl = awsg.generate(&rule);
        let dir = tmp.path().join(cwe.replace('-', "_"));
        std::fs::create_dir_all(&dir).unwrap();
        write_template(&dir, &tpl);
        generated.push(dir);
    }

    assert_eq!(generated.len(), 5);

    if !terraform_available() {
        eprintln!(
            "WARNING: `terraform` binary not found on PATH — skipping validate check. \
             Generated {} templates in {:?}",
            generated.len(),
            tmp.path()
        );
        return;
    }

    for dir in &generated {
        let init = Command::new("terraform")
            .arg("init")
            .arg("-backend=false")
            .arg("-input=false")
            .arg("-no-color")
            .current_dir(dir)
            .output()
            .expect("spawn terraform init");
        assert!(
            init.status.success(),
            "terraform init failed in {dir:?}:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        let validate = Command::new("terraform")
            .arg("validate")
            .arg("-no-color")
            .current_dir(dir)
            .output()
            .expect("spawn terraform validate");
        assert!(
            validate.status.success(),
            "terraform validate failed in {dir:?}:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&validate.stdout),
            String::from_utf8_lossy(&validate.stderr)
        );
    }
}
