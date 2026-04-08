//! Recipe runner — executes amplihack-recipe-runner YAML workflows.
//!
//! Supports step types: bash, agent (mapped to CLI commands), and recipe (sub-recipe).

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

/// Load a recipe by name from the recipes/ directory.
/// Recipe names must be alphanumeric with hyphens/underscores only (path traversal prevention).
pub fn load_recipe_by_name(name: &str, recipes_dir: &Path) -> Result<Recipe> {
    // Reject path traversal attempts
    if name.is_empty()
        || !name
            .replace(".yaml", "")
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!(
            "Invalid recipe name '{name}': must be alphanumeric, hyphens, or underscores"
        );
    }
    let filename = if name.ends_with(".yaml") {
        name.to_string()
    } else {
        format!("{name}.yaml")
    };
    let path = recipes_dir.join(&filename);
    // Verify resolved path stays within recipes_dir
    let canonical_dir = recipes_dir
        .canonicalize()
        .unwrap_or_else(|_| recipes_dir.to_path_buf());
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.clone());
    if !canonical_path.starts_with(&canonical_dir) {
        anyhow::bail!("Recipe path escapes recipes directory");
    }
    load_recipe(&path)
}

/// List available recipes in a directory.
pub fn list_recipes(recipes_dir: &Path) -> Result<Vec<(String, String)>> {
    let mut recipes = Vec::new();
    if !recipes_dir.exists() {
        return Ok(recipes);
    }
    for entry in std::fs::read_dir(recipes_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "yaml")
            && let Ok(recipe) = load_recipe(&path)
        {
            let name = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            recipes.push((name, recipe.description));
        }
    }
    recipes.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(recipes)
}

/// Execute a recipe with initial context variables.
pub fn execute_recipe(
    recipe: &Recipe,
    initial_context: HashMap<String, String>,
    recipes_dir: &Path,
    dry_run: bool,
) -> Result<RecipeResult> {
    let mut ctx = initial_context;
    let mut step_results = Vec::new();

    println!("▶ Recipe: {} ({})", recipe.name, recipe.description);
    println!("  Steps: {}", recipe.steps.len());
    println!();

    for step in &recipe.steps {
        let result = execute_step(step, &mut ctx, recipes_dir, dry_run)?;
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
}

pub(crate) fn execute_step(
    step: &RecipeStep,
    ctx: &mut HashMap<String, String>,
    recipes_dir: &Path,
    dry_run: bool,
) -> Result<StepResult> {
    // Check condition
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
        "agent" => execute_agent_step(step, ctx, dry_run),
        "recipe" => execute_sub_recipe(step, ctx, recipes_dir, dry_run),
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

/// Validate a bash command doesn't contain obvious injection patterns.
/// Blocks shell metacharacters that enable chaining, piping, redirection, or substitution.
fn validate_bash_command(cmd: &str) -> Result<()> {
    const DANGEROUS: &[&str] = &[
        "$(", "${", "`", "\n", "\r", ";", "&&", "||", "|", ">>", "<<", ">", "<", "#",
    ];
    for pat in DANGEROUS {
        if cmd.contains(pat) {
            anyhow::bail!("Rejected unsafe pattern '{pat}' in bash step command");
        }
    }
    // Standalone & (background execution / command separation) — check after && is
    // already covered above so we only need to catch the single-& case.
    if cmd.contains('&') {
        anyhow::bail!("Rejected unsafe pattern '&' in bash step command");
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

fn execute_agent_step(
    step: &RecipeStep,
    ctx: &HashMap<String, String>,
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

    // Map agent steps to CLI commands where possible
    let output = recipe_agents::dispatch_agent(agent, &expanded_prompt, ctx)?;

    Ok(StepResult {
        step_id: step.id.clone(),
        success: true,
        output,
        skipped: false,
    })
}

fn execute_sub_recipe(
    step: &RecipeStep,
    ctx: &mut HashMap<String, String>,
    recipes_dir: &Path,
    dry_run: bool,
) -> Result<StepResult> {
    let recipe_name = step.recipe.as_deref().unwrap_or("");
    let sub_recipe = load_recipe_by_name(recipe_name, recipes_dir)?;

    // Build sub-context from step context + parent context
    let mut sub_ctx = ctx.clone();
    for (k, v) in &step.context {
        sub_ctx.insert(k.clone(), expand_template(v, ctx));
    }

    let result = execute_recipe(&sub_recipe, sub_ctx, recipes_dir, dry_run)?;

    // Merge sub-recipe context back
    for (k, v) in &result.context {
        ctx.insert(k.clone(), v.clone());
    }

    Ok(StepResult {
        step_id: step.id.clone(),
        success: result.success,
        output: format!("Sub-recipe '{}' completed", sub_recipe.name),
        skipped: false,
    })
}

/// Expand {{variable}} templates in a string using context.
pub(crate) fn expand_template(template: &str, ctx: &HashMap<String, String>) -> String {
    let mut result = template.to_string();
    for (key, value) in ctx {
        result = result.replace(&format!("{{{{{key}}}}}"), value);
    }
    result
}

/// Simple condition evaluator: checks for "true", non-empty, or numeric comparisons.
pub(crate) fn evaluate_condition(condition: &str) -> bool {
    let trimmed = condition.trim();
    if trimmed.is_empty() || trimmed == "false" || trimmed == "0" {
        return false;
    }
    if trimmed.contains("{{") {
        return false; // Unresolved variable — skip
    }
    if let Some(idx) = trimmed.find('>') {
        let (left, right) = trimmed.split_at(idx);
        let right = &right[1..];
        if let (Ok(l), Ok(r)) = (left.trim().parse::<i64>(), right.trim().parse::<i64>()) {
            return l > r;
        }
    }
    true
}

fn first_line(s: &str) -> &str {
    s.lines()
        .next()
        .unwrap_or(s)
        .get(..80)
        .unwrap_or(s.lines().next().unwrap_or(s))
}

/// Find the recipes directory relative to the repo root.
pub fn find_recipes_dir() -> PathBuf {
    // Walk up from CWD looking for recipes/
    let mut dir = std::env::current_dir().unwrap_or_default();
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
