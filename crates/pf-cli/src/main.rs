use anyhow::Result;
use clap::{Parser, Subcommand};

mod chain_defs;
mod commands;
mod deploy_cmd;
mod eval_runner;
mod probe_cmd;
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
    /// Analyze a CWE or weakness description
    Analyze {
        /// CWE ID (e.g., CWE-532) or natural language description
        input: String,
    },
    /// Generate Terraform templates for a weakness
    Generate {
        /// CWE ID to generate templates for
        cwe_id: String,
    },
    /// Compose a killchain from multiple weaknesses
    Compose {
        /// CWE IDs to compose into a killchain
        #[arg(required = true)]
        cwe_ids: Vec<String>,
    },
    /// Deploy a killchain (dry-run by default)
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
    /// Run the evaluation framework
    Eval {
        /// Maximum eval level to run (1-12)
        #[arg(short, long, default_value = "9")]
        level: u8,
    },
    /// Run full pipeline for a reference killchain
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
    }

    Ok(())
}
