use anyhow::Result;
use clap::{Parser, Subcommand};

mod chain_defs;
mod commands;
mod deploy_cmd;
mod eval_runner;
mod feedback_cmd;
mod flashcard_cmd;
mod gym_cmd;
mod gym_ext_cmd;
mod multi_chain_cmd;
mod owasp_cmd;
mod probe_cmd;
mod recipe_agents;
pub mod recipe_cmd;
mod scenario_cmd;
mod scenario_resolver;
mod validate_cmd;

#[derive(Parser)]
#[command(name = "powderfinger")]
#[command(about = "Dynamic killchain generation from CWE descriptions")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Analyze {
        input: String,
    },
    Generate {
        cwe_id: String,
    },
    Compose {
        #[arg(required = true)]
        cwe_ids: Vec<String>,
    },
    Deploy {
        /// CWE IDs to compose and deploy
        #[arg(required = true)]
        cwe_ids: Vec<String>,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        /// Actually apply (requires Azure auth)
        #[arg(long)]
        apply: bool,
    },
    Eval {
        #[arg(short, long, default_value = "9")]
        level: u8,
    },
    Pipeline {
        /// Killchain name: nationfirst, ridgeline, or a chain ID (e.g., S1-EX-01)
        name: String,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
    },
    /// Validate generated Terraform using `terraform init + validate`
    Validate {
        /// Directory containing generated Terraform files
        #[arg(default_value = "./deploy")]
        dir: String,
        /// Validate all chain subdirectories
        #[arg(long)]
        all: bool,
    },
    /// Deploy a reference killchain to Azure
    DeployPipeline {
        /// Chain ID (e.g., S1-EX-01) or killchain name
        chain_id: String,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        /// Action: plan, apply, destroy, validate, probe
        #[arg(short, long, default_value = "plan")]
        action: String,
        /// Unique run ID for repeatable/parallel deployments (auto-generated if omitted)
        #[arg(long)]
        run_id: Option<String>,
    },
    /// Run a recipe workflow from recipes/
    Recipe {
        #[command(subcommand)]
        action: RecipeAction,
    },
    /// Generate or inspect the flashcard template library
    Flashcard {
        #[command(subcommand)]
        action: FlashcardAction,
    },
    /// Manage and deploy killchain library templates
    Library {
        #[command(subcommand)]
        action: LibraryAction,
    },
    /// Show validation feedback for templates
    Feedback {
        /// Specific CWE ID (if omitted, shows all)
        cwe_id: Option<String>,
    },
    /// OWASP Benchmark integration — deploy vulnerable infra for OWASP+CWE combos
    Owasp {
        #[command(subcommand)]
        action: OwaspAction,
    },
    /// Generate killchain from a natural language attack scenario
    Scenario {
        /// Attack description, vulnerability keywords, or OWASP categories
        description: String,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        /// Action: resolve (show plan), generate (write terraform), deploy (apply to Azure)
        #[arg(short, long, default_value = "resolve")]
        action: String,
    },
    /// Detection evaluation gym — D-series levels
    Gym {
        #[command(subcommand)]
        action: GymAction,
    },
}

#[derive(Subcommand)]
enum FlashcardAction {
    /// Generate flashcard templates for all supported CWEs
    Generate {
        /// Output directory
        #[arg(short, long, default_value = "./data/flashcards")]
        output: String,
    },
    /// Show flashcard library statistics
    Stats,
}

#[derive(Subcommand)]
enum RecipeAction {
    /// List available recipes
    List,
    /// Show details of a recipe
    Show {
        /// Recipe name (e.g., master-workflow)
        name: String,
    },
    /// Execute a recipe (dry-run by default)
    Run {
        /// Recipe name (e.g., master-workflow)
        name: String,
        /// Context variables as KEY=VALUE pairs
        #[arg(short, long)]
        var: Vec<String>,
        /// Actually execute (without this flag, dry-run only)
        #[arg(long)]
        execute: bool,
    },
}

#[derive(Subcommand)]
enum LibraryAction {
    /// List all killchain library templates
    List,
    /// Deploy one or more library chains (dry-run by default)
    Deploy {
        /// Chain IDs, category names, or "all"
        #[arg(required = true)]
        chain_ids: Vec<String>,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        /// Action: dry-run, plan, apply, destroy, validate
        #[arg(short, long, default_value = "dry-run")]
        action: String,
        /// Unique run ID for repeatable/parallel deployments
        #[arg(long)]
        run_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum OwaspAction {
    /// Show OWASP Benchmark coverage analysis
    Coverage,
    /// Show OWASP Benchmark ground truth statistics
    Stats,
    /// Generate deployable template for an OWASP+CWE combination
    Generate {
        /// OWASP category name or CWE ID (e.g., "sql injection", "CWE-89", "89")
        query: String,
        /// Output directory for terraform files
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
    },
    /// List all OWASP Benchmark categories
    List,
    /// Show full OWASP Top 10:2025 coverage (all CWE families)
    Top10 {
        /// Optional: filter to a specific category (e.g., "A01", "injection")
        category: Option<String>,
    },
    /// Generate template + vulnerable app for an OWASP+CWE combo (end-to-end)
    Deploy {
        /// OWASP category name or CWE ID
        query: String,
        /// Output directory
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        /// Action: generate (default), plan, apply, destroy
        #[arg(short, long, default_value = "generate")]
        action: String,
    },
}

#[derive(Subcommand)]
enum GymAction {
    /// Run D-series detection eval at a specific level
    Level {
        /// Detection level (1-12)
        level: u32,
    },
    /// Run all D-levels up to max
    All {
        /// Max level to run (default: 12)
        #[arg(short, long, default_value = "12")]
        max: u32,
    },
    /// Run gym against the eval-c secret chain
    SecretChain,
    /// Show negative corpus statistics
    Negatives,
    /// Run benchmark suite (catalog, nationfirst, ridgeline, secret-chain)
    Benchmark {
        /// Suite name: catalog, nationfirst, ridgeline, secret-chain, or all
        #[arg(default_value = "all")]
        suite: String,
    },
    /// Analyze gym failures and generate improvement proposals
    Improve,
    /// Load external benchmark corpus (TerraGoat, KICS, Checkov)
    External {
        /// Corpus source: terragoat, kics, checkov, or list
        #[arg(default_value = "list")]
        source: String,
        /// Path to cloned repository
        #[arg(short, long)]
        repo_dir: Option<String>,
    },
    /// Apply accepted improvement proposals to agent markdown files
    Apply {
        /// Path to agents directory
        #[arg(short, long, default_value = "agents")]
        agents_dir: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Analyze { input } => commands::analyze(&input)?,
        Commands::Generate { cwe_id } => commands::generate(&cwe_id)?,
        Commands::Compose { cwe_ids } => commands::compose(&cwe_ids)?,
        Commands::Deploy {
            cwe_ids,
            output_dir,
            apply,
        } => deploy_cmd::deploy(&cwe_ids, &output_dir, apply)?,
        Commands::Eval { level } => commands::eval(level)?,
        Commands::Pipeline { name, output_dir } => commands::pipeline(&name, &output_dir)?,
        Commands::Validate { dir, all } => {
            if all {
                validate_cmd::validate_all(&dir)?
            } else {
                validate_cmd::validate_terraform(&dir)?
            }
        }
        Commands::DeployPipeline {
            chain_id,
            output_dir,
            action,
            run_id,
        } => deploy_cmd::deploy_pipeline(&chain_id, &output_dir, &action, run_id.as_deref())?,
        Commands::Recipe { action } => {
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
                    let result = recipe_cmd::execute_recipe(&recipe, ctx, &recipes_dir, dry_run)?;
                    println!("\n--- Result ---");
                    println!("Success: {}", result.success);
                    println!(
                        "Steps: {}/{}",
                        result.steps.iter().filter(|s| s.success).count(),
                        result.steps.len()
                    );
                }
            }
        }
        Commands::Flashcard { action } => match action {
            FlashcardAction::Generate { output } => flashcard_cmd::generate_flashcards(&output)?,
            FlashcardAction::Stats => flashcard_cmd::flashcard_stats()?,
        },
        Commands::Library { action } => match action {
            LibraryAction::List => multi_chain_cmd::list_chains()?,
            LibraryAction::Deploy {
                chain_ids,
                output_dir,
                action,
                run_id,
            } => multi_chain_cmd::deploy_library_chains(
                &chain_ids,
                &output_dir,
                &action,
                run_id.as_deref(),
            )?,
        },
        Commands::Feedback { cwe_id } => {
            if let Some(id) = cwe_id {
                feedback_cmd::feedback_for_cwe(&id)?
            } else {
                feedback_cmd::feedback_all()?
            }
        }
        Commands::Owasp { action } => owasp_cmd::run(action)?,
        Commands::Scenario {
            description,
            output_dir,
            action,
        } => scenario_cmd::run(&description, &output_dir, &action)?,
        Commands::Gym { action } => match action {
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
        },
    }

    Ok(())
}
