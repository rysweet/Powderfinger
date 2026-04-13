//! Recipe runner — executes YAML workflows with bash, agent, and sub-recipe steps.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::recipe_agents;

/// A parsed recipe from YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recipe {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    pub steps: Vec<RecipeStep>,
}

/// A single step in a recipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipeStep {
    pub id: String,
    #[serde(rename = "type", default)]
    pub step_type: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub recipe: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub parse_json: bool,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub context: HashMap<String, String>,
}

/// Result of executing a single step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepResult {
    pub step_id: String,
    pub success: bool,
    pub output: String,
    #[serde(default)]
    pub skipped: bool,
}

/// Result of executing an entire recipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipeResult {
    pub recipe_name: String,
    pub steps: Vec<StepResult>,
    pub success: bool,
    pub context: HashMap<String, String>,
}

/// Load a recipe from a YAML file.
pub fn load_recipe(path: &Path) -> Result<Recipe> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read recipe: {}", path.display()))?;
    serde_yaml::from_str(&content)
        .with_context(|| format!("Failed to parse recipe: {}", path.display()))
}

/// Load a recipe by name — must be alphanumeric/hyphens/underscores only.
pub fn load_recipe_by_name(name: &str, recipes_dir: &Path) -> Result<Recipe> {
    if name.is_empty()
        || !name
            .replace(".yaml", "")
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("Invalid recipe name '{name}': must be alphanumeric, hyphens, or underscores");
    }
    let filename = if name.ends_with(".yaml") {
        name.to_string()
    } else {
        format!("{name}.yaml")
    };
    let path = recipes_dir.join(&filename);
    let canonical_dir = recipes_dir
        .canonicalize()
        .unwrap_or_else(|_| recipes_dir.to_path_buf());
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.clone());
    if !canonical_path.starts_with(&canonical_dir) {
        bail!("Recipe path escapes recipes directory");
    }
    load_recipe(&path)
}

pub fn list_recipes(recipes_dir: &Path) -> Result<Vec<(String, String)>> {
    let mut recipes = Vec::new();
    if !recipes_dir.exists() {
        return Ok(recipes);
    }
    for entry in std::fs::read_dir(recipes_dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "yaml")
            && let Ok(recipe) = load_recipe(&path)
        {
            let name = match path.file_stem() {
                Some(s) => s.to_string_lossy().to_string(),
                None => {
                    eprintln!("warn: recipe path has no file stem: {}", path.display());
                    continue;
                }
            };
            recipes.push((name, recipe.description));
        }
    }
    recipes.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(recipes)
}

pub fn execute_recipe<'a>(
    recipe: &'a Recipe,
    initial_context: HashMap<String, String>,
    recipes_dir: &'a Path,
    dry_run: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<RecipeResult>> + 'a>> {
    Box::pin(async move {
        let mut ctx = initial_context;
        let mut step_results = Vec::new();

        // Resolve agents directory (sibling to recipes/)
        let agents_dir = recipes_dir
            .parent()
            .unwrap_or(Path::new("."))
            .join("agents");

        println!("▶ Recipe: {} ({})", recipe.name, recipe.description);
        println!("  Steps: {}", recipe.steps.len());
        println!();

        for step in &recipe.steps {
            let result = execute_step(step, &mut ctx, recipes_dir, &agents_dir, dry_run).await?;
            let success = result.success;
            step_results.push(result);
            if !success {
                println!("  ✗ Step '{}' failed — aborting recipe", step.id);
                return Ok(RecipeResult {
                    recipe_name: recipe.name.clone(),
                    steps: step_results,
                    success: false,
                    context: ctx,
                });
            }
        }

        println!("✓ Recipe '{}' completed successfully", recipe.name);
        Ok(RecipeResult {
            recipe_name: recipe.name.clone(),
            steps: step_results,
            success: true,
            context: ctx,
        })
    })
}

pub(crate) async fn execute_step(
    step: &RecipeStep,
    ctx: &mut HashMap<String, String>,
    recipes_dir: &Path,
    agents_dir: &Path,
    dry_run: bool,
) -> Result<StepResult> {
    if let Some(ref cond) = step.condition {
        let expanded = expand_template(cond, ctx);
        if !evaluate_condition(&expanded) {
            println!("  ⊘ Step '{}' skipped (condition: {expanded})", step.id);
            return Ok(StepResult {
                step_id: step.id.clone(),
                success: true,
                output: String::new(),
                skipped: true,
            });
        }
    }

    // Determine step type
    let step_type = step
        .step_type
        .as_deref()
        .unwrap_or(if step.recipe.is_some() {
            "recipe"
        } else {
            "bash"
        });

    let result = match step_type {
        "bash" => execute_bash_step(step, ctx, dry_run),
        "agent" => execute_agent_step(step, ctx, agents_dir, dry_run).await,
        "recipe" => execute_sub_recipe(step, ctx, recipes_dir, dry_run).await,
        other => bail!("Unknown step type: {other}"),
    }?;

    // Store output in context
    if let Some(ref output_key) = step.output {
        ctx.insert(output_key.clone(), result.output.clone());
    }

    let status = if result.success { "✓" } else { "✗" };
    println!("  {status} Step '{}' [{step_type}]", step.id);
    Ok(result)
}

fn validate_bash_command(cmd: &str) -> Result<()> {
    for pat in [
        "$(", "${", "`", "\n", "\r", ";", "&&", "||", "|", ">>", "<<", ">", "<", "#",
    ] {
        if cmd.contains(pat) {
            bail!("Rejected unsafe pattern '{pat}' in bash step");
        }
    }
    if cmd.contains('&') {
        bail!("Rejected unsafe pattern '&' in bash step");
    }
    Ok(())
}

pub(crate) fn execute_bash_step(
    step: &RecipeStep,
    ctx: &HashMap<String, String>,
    dry_run: bool,
) -> Result<StepResult> {
    let command = step.command.as_deref().unwrap_or("");
    let expanded = expand_template(command, ctx);

    // Validate expanded command for injection patterns
    validate_bash_command(&expanded)?;

    if dry_run {
        return Ok(StepResult {
            step_id: step.id.clone(),
            success: true,
            output: format!("[dry-run] would execute: {}", first_line(&expanded)),
            skipped: false,
        });
    }

    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&expanded)
        .output()
        .with_context(|| format!("Failed to run bash step '{}'", step.id))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let combined = if stderr.is_empty() {
        stdout
    } else {
        format!("{stdout}\n{stderr}")
    };

    Ok(StepResult {
        step_id: step.id.clone(),
        success: output.status.success(),
        output: combined,
        skipped: false,
    })
}

async fn execute_agent_step(
    step: &RecipeStep,
    ctx: &HashMap<String, String>,
    agents_dir: &Path,
    dry_run: bool,
) -> Result<StepResult> {
    let agent = step.agent.as_deref().unwrap_or("unknown");
    let prompt = step.prompt.as_deref().unwrap_or("");
    let expanded_prompt = expand_template(prompt, ctx);

    if dry_run {
        return Ok(StepResult {
            step_id: step.id.clone(),
            success: true,
            output: format!(
                "[dry-run] agent={agent}, prompt={}",
                first_line(&expanded_prompt)
            ),
            skipped: false,
        });
    }

    // Investigation agents → dispatch via RustyClawd LLM
    if recipe_agents::is_investigation_agent(agent) {
        let output =
            recipe_agents::dispatch_investigation_agent(agent, &expanded_prompt, ctx, agents_dir)
                .await?;
        println!("    🤖 {agent} → LLM execution complete");
        return Ok(StepResult {
            step_id: step.id.clone(),
            success: true,
            output,
            skipped: false,
        });
    }

    // Non-investigation agents: local dispatch
    let output = recipe_agents::dispatch_agent(agent, &expanded_prompt, ctx)?;

    Ok(StepResult {
        step_id: step.id.clone(),
        success: true,
        output,
        skipped: false,
    })
}

async fn execute_sub_recipe(
    step: &RecipeStep,
    ctx: &mut HashMap<String, String>,
    recipes_dir: &Path,
    dry_run: bool,
) -> Result<StepResult> {
    let recipe_name = step.recipe.as_deref().unwrap_or("");
    let sub_recipe = load_recipe_by_name(recipe_name, recipes_dir)?;

    let mut sub_ctx = ctx.clone();
    for (k, v) in &step.context {
        sub_ctx.insert(k.clone(), expand_template(v, ctx));
    }

    let result = execute_recipe(&sub_recipe, sub_ctx, recipes_dir, dry_run).await?;

    for (k, v) in &result.context {
        ctx.insert(k.to_string(), v.to_string());
    }

    Ok(StepResult {
        step_id: step.id.clone(),
        success: result.success,
        output: format!("Sub-recipe '{}' completed", sub_recipe.name),
        skipped: false,
    })
}

pub(crate) fn expand_template(template: &str, ctx: &HashMap<String, String>) -> String {
    let mut result = template.to_string();
    for (key, value) in ctx {
        let safe: String = value
            .chars()
            .filter(|c| {
                !matches!(
                    c,
                    '`' | '$' | ';' | '|' | '&' | '\n' | '\r' | '>' | '<' | '#'
                )
            })
            .collect();
        result = result.replace(&format!("{{{{{key}}}}}"), &safe);
    }
    result
}

pub(crate) fn evaluate_condition(condition: &str) -> bool {
    let t = condition.trim();
    if t.is_empty() || t == "false" || t == "0" || t.contains("{{") {
        return false;
    }
    if let Some(idx) = t.find('>') {
        let (left, right) = t.split_at(idx);
        let right = &right[1..];
        return matches!((left.trim().parse::<i64>(), right.trim().parse::<i64>()), (Ok(l), Ok(r)) if l > r);
    }
    true
}

fn first_line(s: &str) -> &str {
    let line = s.lines().next().unwrap_or(s);
    line.get(..80).unwrap_or(line)
}

pub fn find_recipes_dir() -> PathBuf {
    let mut dir = std::env::current_dir().unwrap_or_else(|e| {
        eprintln!("warn: failed to get current directory: {e}");
        PathBuf::from(".")
    });
    for _ in 0..5 {
        let candidate = dir.join("recipes");
        if candidate.is_dir() {
            return candidate;
        }
        if !dir.pop() {
            break;
        }
    }
    PathBuf::from("recipes")
}

#[cfg(test)]
#[path = "recipe_cmd_tests.rs"]
mod tests;
