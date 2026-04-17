//! AWS provider command implementations (generate/compose).

use anyhow::Result;
use pf_terraform::AwsTerraformGenerator;
use pf_terrain::aws;

pub fn generate_aws(cwe_id: &str) -> Result<()> {
    let rule = aws::rule_for_cwe(cwe_id)
        .ok_or_else(|| anyhow::anyhow!("No AWS terrain rule for {cwe_id}"))?;
    println!("=== AWS generator for {cwe_id} ===");
    println!("  {}", rule.description);
    println!("  Resources: {}", rule.resources.len());
    for r in &rule.resources {
        println!("    - {:?}: {}", r.kind, r.name);
    }

    let awsg = AwsTerraformGenerator::new();
    let tpl = awsg.generate(&rule);
    println!("  main.tf: {} bytes", tpl.main_tf.len());
    println!("\n--- providers.tf ---\n{}", tpl.providers_tf);
    println!("\n--- main.tf ---\n{}", tpl.main_tf);
    if !tpl.variables_tf.is_empty() {
        println!("\n--- variables.tf ---\n{}", tpl.variables_tf);
    }
    if !tpl.outputs_tf.is_empty() {
        println!("\n--- outputs.tf ---\n{}", tpl.outputs_tf);
    }
    Ok(())
}

pub fn compose_aws(cwe_ids: &[String]) -> Result<()> {
    let awsg = AwsTerraformGenerator::new();
    println!("=== AWS compose: {} CWEs ===", cwe_ids.len());
    let mut combined_main = String::new();
    let mut combined_vars = String::new();
    let mut combined_outputs = String::new();
    for (idx, cwe_id) in cwe_ids.iter().enumerate() {
        let rule = aws::rule_for_cwe(cwe_id)
            .ok_or_else(|| anyhow::anyhow!("No AWS terrain rule for {cwe_id}"))?;
        let tpl = awsg.generate(&rule);
        println!(
            "  Step {}: {cwe_id} — {} resources ({} bytes)",
            idx + 1,
            rule.resources.len(),
            tpl.main_tf.len()
        );
        if idx == 0 {
            combined_vars = tpl.variables_tf.clone();
        }
        combined_main.push_str(&tpl.main_tf);
        combined_main.push('\n');
        combined_outputs.push_str(&tpl.outputs_tf);
        combined_outputs.push('\n');
    }
    let providers = awsg.providers_tf();
    println!("  Merged main.tf: {} bytes", combined_main.len());
    println!("\n--- providers.tf ---\n{providers}");
    println!("\n--- main.tf ---\n{combined_main}");
    if !combined_vars.is_empty() {
        println!("\n--- variables.tf ---\n{combined_vars}");
    }
    if !combined_outputs.is_empty() {
        println!("\n--- outputs.tf ---\n{combined_outputs}");
    }
    Ok(())
}
