use anyhow::Result;
use clap::{Parser, Subcommand};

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
    /// Run the evaluation framework
    Eval {
        /// Maximum eval level to run (1-12)
        #[arg(short, long, default_value = "6")]
        level: u8,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Analyze { input } => {
            println!("Analyzing: {input}");
            println!("TODO: Implement CWE analysis pipeline");
        }
        Commands::Generate { cwe_id } => {
            println!("Generating templates for: {cwe_id}");
            println!("TODO: Implement template generation pipeline");
        }
        Commands::Compose { cwe_ids } => {
            println!("Composing killchain from: {}", cwe_ids.join(", "));
            println!("TODO: Implement killchain composition");
        }
        Commands::Eval { level } => {
            println!("Running evaluation up to L{level}");
            println!("TODO: Implement evaluation runner");
        }
    }

    Ok(())
}
