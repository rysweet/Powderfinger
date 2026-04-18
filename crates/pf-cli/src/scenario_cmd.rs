//! Scenario command — resolve narrative descriptions into killchains
//! and optionally generate/deploy Terraform.

use anyhow::Result;
use pf_composer::KillchainComposer;
use pf_cwe::embedded_catalog;
use pf_terraform::TerraformGenerator;
use pf_terrain::planner::TerrainPlanner;
use pf_types::weakness::Weakness;

use crate::scenario_resolver::{ResolvedScenario, resolve_scenario};

/// Run the scenario command with the given action.
pub fn run(
    description: &str,
    output_dir: &str,
    action: &str,
    provider: &str,
    max_cost: Option<f64>,
    estimate_cost: bool,
) -> Result<()> {
    let scenario = resolve_scenario(description);

    if scenario.steps.is_empty() {
        println!("❌ Could not resolve any deployable CWEs from the description.");
        println!("   Try using specific vulnerability names (e.g., \"SQL injection\",");
        println!("   \"SSRF\", \"weak crypto\") or CWE IDs (e.g., \"CWE-89\").");
        return Ok(());
    }

    print_resolution(&scenario);

    match (provider, action) {
        (_, "resolve") => {
            if estimate_cost || max_cost.is_some() {
                println!(
                    "  Note: --estimate-cost/--max-cost require `action=generate` or `deploy`."
                );
            }
            Ok(())
        }
        ("aws", "generate") | ("aws", "deploy") => {
            if estimate_cost || max_cost.is_some() {
                println!(
                    "  Note: --estimate-cost/--max-cost are currently Azure-only; ignored for AWS."
                );
            }
            generate_scenario_aws(&scenario, output_dir)
        }
        ("azure", "generate") | ("", "generate") => {
            generate_scenario(&scenario, output_dir)?;
            let chain_dir = format!("{output_dir}/{}", scenario.name);
            gate_or_return(&chain_dir, max_cost, estimate_cost)
        }
        ("azure", "deploy") | ("", "deploy") => {
            generate_scenario(&scenario, output_dir)?;
            let chain_dir = format!("{output_dir}/{}", scenario.name);
            match crate::cost_cmd::run_gate(
                std::path::Path::new(&chain_dir),
                max_cost,
                estimate_cost,
            )? {
                crate::cost_cmd::GateOutcome::EstimatedOnly => return Ok(()),
                crate::cost_cmd::GateOutcome::Proceed => {}
            }
            println!("\n=== Deploying to Azure ===");
            crate::deploy_cmd::deploy_pipeline(&scenario.name, output_dir, "apply", None)
        }
        (p, a) => anyhow::bail!("Unknown provider/action: {p}/{a}"),
    }
}

fn generate_scenario_aws(scenario: &ResolvedScenario, output_dir: &str) -> Result<()> {
    use pf_terraform::AwsTerraformGenerator;
    use pf_terrain::aws;

    let awsg = AwsTerraformGenerator::new();
    let chain_dir = format!("{output_dir}/{}", scenario.name);
    std::fs::create_dir_all(&chain_dir)?;

    let mut main_tf = String::new();
    let mut outputs_tf = String::new();
    let mut variables_tf = String::new();
    let mut unknown = Vec::new();
    for step in &scenario.steps {
        match aws::rule_for_cwe(&step.cwe_id) {
            Some(rule) => {
                let tpl = awsg.generate(&rule);
                if variables_tf.is_empty() {
                    variables_tf = tpl.variables_tf.clone();
                }
                main_tf.push_str(&tpl.main_tf);
                main_tf.push('\n');
                outputs_tf.push_str(&tpl.outputs_tf);
                outputs_tf.push('\n');
            }
            None => unknown.push(step.cwe_id.clone()),
        }
    }
    if !unknown.is_empty() {
        println!("  Skipped (no AWS rule): {}", unknown.join(", "));
    }
    std::fs::write(format!("{chain_dir}/providers.tf"), awsg.providers_tf())?;
    std::fs::write(format!("{chain_dir}/main.tf"), &main_tf)?;
    if !variables_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/variables.tf"), &variables_tf)?;
    }
    if !outputs_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/outputs.tf"), &outputs_tf)?;
    }
    println!("\n=== Generated (AWS) ===");
    println!("  Chain dir: {chain_dir}");
    println!("  main.tf:   {} bytes", main_tf.len());
    Ok(())
}

fn gate_or_return(chain_dir: &str, max_cost: Option<f64>, estimate_cost: bool) -> Result<()> {
    match crate::cost_cmd::run_gate(std::path::Path::new(chain_dir), max_cost, estimate_cost)? {
        crate::cost_cmd::GateOutcome::EstimatedOnly => Ok(()),
        crate::cost_cmd::GateOutcome::Proceed => Ok(()),
    }
}

fn print_resolution(scenario: &ResolvedScenario) {
    println!("╔══ Scenario Resolution ══╗");
    println!("║ Input: {}", truncate(&scenario.description, 60));
    println!("║ Steps: {}", scenario.steps.len());
    println!("╠═════════════════════════╗");
    for (i, step) in scenario.steps.iter().enumerate() {
        println!(
            "║ {}. {} — {} [{:?}]",
            i + 1,
            step.cwe_id,
            step.cwe_name,
            step.phase
        );
        println!("║    Reason: {}", step.reason);
    }
    println!("╚═════════════════════════╝");
    println!("\n  CWE chain: {}", scenario.cwe_ids().join(" → "));
}

fn generate_scenario(scenario: &ResolvedScenario, output_dir: &str) -> Result<()> {
    let catalog = embedded_catalog();
    let planner = TerrainPlanner::new();
    let generator = TerraformGenerator::new();
    let composer = KillchainComposer::new();

    let mut steps = Vec::new();
    let mut needs_identity = false;

    for step in &scenario.steps {
        let entry = catalog
            .get(&step.cwe_id)
            .ok_or_else(|| anyhow::anyhow!("CWE {} not in catalog", step.cwe_id))?;

        let plan = planner.plan_for_cwe(&step.cwe_id);
        let template = generator.generate(&plan);

        let has_identity = plan
            .resources
            .iter()
            .any(|r| format!("{:?}", r.resource_type).contains("Identity"));
        needs_identity = needs_identity || has_identity;

        let mut weakness = Weakness::new(&entry.name, &entry.description).with_cwe(&step.cwe_id);
        weakness.terraform_template = Some(template);
        weakness.resource_plan = Some(plan);

        steps.push((weakness, step.phase.clone()));
    }

    let killchain = composer.compose(&scenario.name, &scenario.description, steps)?;
    let merged = composer.merge_templates(&killchain)?;

    let chain_dir = format!("{output_dir}/{}", scenario.name);
    std::fs::create_dir_all(&chain_dir)?;

    let providers = if needs_identity {
        pf_terraform::providers_tf_with_identity("~> 4.0")
    } else {
        pf_terraform::providers_tf("~> 4.0")
    };

    std::fs::write(format!("{chain_dir}/providers.tf"), providers)?;
    std::fs::write(format!("{chain_dir}/main.tf"), &merged.main_tf)?;
    if !merged.variables_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/variables.tf"), &merged.variables_tf)?;
    }
    if !merged.outputs_tf.is_empty() {
        std::fs::write(format!("{chain_dir}/outputs.tf"), &merged.outputs_tf)?;
    }

    // Generate vuln app code if applicable
    let mut app_count = 0;
    for step in &scenario.steps {
        if let Some(app) = pf_terraform::vuln_apps::vuln_app_for_cwe(&step.cwe_id) {
            let app_dir = format!("{chain_dir}/apps/{}", app.name);
            std::fs::create_dir_all(&app_dir)?;
            for (path, content) in &app.files {
                let full = format!("{app_dir}/{path}");
                if let Some(parent) = std::path::Path::new(&full).parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&full, content)?;
            }
            app_count += 1;
        }
    }

    println!("\n=== Generated ===");
    println!("  Chain dir:  {chain_dir}");
    println!("  main.tf:    {} bytes", merged.main_tf.len());
    println!("  Vuln apps:  {app_count}");
    println!(
        "  Killchain:  {} steps, {} connections",
        killchain.step_count(),
        killchain.connections.len()
    );

    // Validate terraform if available
    let tf = pf_deployer::TerraformCli::new();
    if tf.is_available() {
        let chain_path = std::path::Path::new(&chain_dir);
        match tf.init(chain_path).and_then(|_| tf.validate(chain_path)) {
            Ok(output) => println!("  Terraform:  ✓ valid\n{output}"),
            Err(e) => println!("  Terraform:  ⚠ validation failed: {e}"),
        }
    }

    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &s[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_scenario() {
        let scenario = resolve_scenario("SQL injection and weak crypto");
        let dir = std::env::temp_dir()
            .join("pf-scenario-test")
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_dir_all(&dir); // pre-test cleanup; absent is fine
        let result = generate_scenario(&scenario, &dir);
        assert!(result.is_ok());
        let chain_dir = format!("{dir}/{}", scenario.name);
        assert!(std::path::Path::new(&format!("{chain_dir}/main.tf")).exists());
        if let Err(e) = std::fs::remove_dir_all(&dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("warning: post-test cleanup failed for {dir}: {e}");
        }
    }

    #[test]
    fn test_run_resolve() {
        let result = run(
            "SSRF and path traversal",
            "/tmp/pf-test",
            "resolve",
            "azure",
            None,
            false,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_run_aws_generate() {
        let dir = std::env::temp_dir()
            .join("pf-scenario-aws-test")
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_dir_all(&dir);
        let result = run(
            "SQL injection and weak crypto",
            &dir,
            "generate",
            "aws",
            None,
            false,
        );
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
