//! Subcommand dispatcher helpers extracted from main.rs to keep the binary
//! entrypoint under the 400-line module-size limit.

use anyhow::Result;

use crate::cli_args::{GymAction, RecipeAction, RemediateAction};
use crate::{
    gym_cmd, recipe_cmd, remediate_cmd, remediate_history, remediate_propose_cmd,
    remediate_stats_cmd,
};

pub fn parse_severity(s: &str) -> Result<pf_types::weakness::Severity> {
    use pf_types::weakness::Severity;
    match s.to_ascii_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(anyhow::anyhow!(
            "invalid --fail-on '{other}' (expected: low|medium|high|critical)"
        )),
    }
}

pub async fn dispatch_remediate(action: RemediateAction) -> Result<()> {
    match action {
        RemediateAction::Run {
            run_id,
            output_dir,
            subscription,
            json,
        } => {
            remediate_cmd::remediate(&run_id, &output_dir, subscription.as_deref(), json)?;
        }
        RemediateAction::Stats { cwe, format, db } => {
            let path = match db {
                Some(p) => std::path::PathBuf::from(p),
                None => remediate_history::default_db_path()?,
            };
            remediate_stats_cmd::run(&path, cwe.as_deref(), &format)?;
        }
        RemediateAction::Propose {
            cwe_id,
            output,
            edit,
        } => {
            let out = output.as_deref().map(std::path::Path::new);
            remediate_propose_cmd::run(&cwe_id, out, edit).await?;
        }
    }
    Ok(())
}

pub async fn dispatch_recipe(action: RecipeAction) -> Result<()> {
    let recipes_dir = recipe_cmd::find_recipes_dir();
    match action {
        RecipeAction::List => {
            let list = recipe_cmd::list_recipes(&recipes_dir)?;
            if list.is_empty() {
                println!("No recipes found in {}", recipes_dir.display());
            } else {
                println!("Available recipes:");
                for (name, desc) in &list {
                    println!("  {name:<30} {desc}");
                }
            }
        }
        RecipeAction::Show { name } => {
            let recipe = recipe_cmd::load_recipe_by_name(&name, &recipes_dir)?;
            println!(
                "Recipe: {} (v{}) — {}",
                recipe.name, recipe.version, recipe.description
            );
            for step in &recipe.steps {
                let kind = step
                    .step_type
                    .as_deref()
                    .unwrap_or(if step.recipe.is_some() { "recipe" } else { "?" });
                print!("  {} [{kind}]", step.id);
                if let Some(ref a) = step.agent {
                    print!(" agent={a}");
                }
                if let Some(ref s) = step.recipe {
                    print!(" sub={s}");
                }
                if let Some(ref c) = step.condition {
                    print!(" if={c}");
                }
                println!();
            }
        }
        RecipeAction::Run { name, var, execute } => {
            let recipe = recipe_cmd::load_recipe_by_name(&name, &recipes_dir)?;
            let mut ctx = std::collections::HashMap::new();
            for v in &var {
                if let Some((k, val)) = v.split_once('=') {
                    ctx.insert(k.to_string(), val.to_string());
                }
            }
            let dry_run = !execute;
            if dry_run {
                println!("(dry-run mode — pass --execute to run for real)\n");
            }
            let result = recipe_cmd::execute_recipe(&recipe, ctx, &recipes_dir, dry_run).await?;
            println!("\n--- Result ---");
            println!("Success: {}", result.success);
            println!(
                "Steps: {}/{}",
                result.steps.iter().filter(|s| s.success).count(),
                result.steps.len()
            );
        }
    }
    Ok(())
}

pub fn dispatch_gym(action: GymAction) -> Result<()> {
    match action {
        GymAction::Level { level } => gym_cmd::run_level(level)?,
        GymAction::All { max } => gym_cmd::run_all_levels(max)?,
        GymAction::SecretChain => gym_cmd::run_secret_chain()?,
        GymAction::Negatives => gym_cmd::show_negative_corpus()?,
        GymAction::Benchmark { suite } => gym_cmd::run_benchmark(&suite)?,
        GymAction::Improve => gym_cmd::run_improve()?,
        GymAction::External { source, repo_dir } => {
            gym_cmd::run_external(&source, repo_dir.as_deref())?
        }
        GymAction::Apply { agents_dir } => gym_cmd::run_apply(&agents_dir)?,
    }
    Ok(())
}
