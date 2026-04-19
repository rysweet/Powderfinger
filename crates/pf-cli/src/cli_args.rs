//! CLI argument definitions (clap types).

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "powderfinger")]
#[command(about = "Dynamic killchain generation from CWE descriptions")]
#[command(version)]
pub struct Cli {
    /// OTEL collector endpoint (e.g., http://localhost:4317)
    #[arg(long, global = true)]
    pub otel_endpoint: Option<String>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Analyze {
        /// CWE identifier (e.g. "CWE-89") or free-text keyword for the
        /// legacy keyword search. Omit when using `--semantic`.
        #[arg(default_value = "")]
        input: String,
        /// Free-text query routed through the semantic-search pipeline.
        #[arg(long)]
        semantic: Option<String>,
        /// Number of semantic hits to return.
        #[arg(long, default_value_t = 10)]
        top_k: usize,
        /// Output format for semantic hits: "table" (default) or "json".
        #[arg(long, default_value = "table")]
        format: String,
    },
    Generate {
        cwe_id: String,
        /// Cloud provider: azure (default) or aws
        #[arg(long, default_value = "azure")]
        provider: String,
    },
    Compose {
        #[arg(required = true)]
        cwe_ids: Vec<String>,
        /// Cloud provider: azure (default) or aws
        #[arg(long, default_value = "azure")]
        provider: String,
    },
    Deploy {
        #[arg(required = true)]
        cwe_ids: Vec<String>,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        #[arg(long)]
        apply: bool,
        /// Abort with exit 6 if estimated monthly cost exceeds this USD ceiling.
        #[arg(long)]
        max_cost: Option<f64>,
        /// Print the pre-flight cost estimate and exit (no deploy).
        #[arg(long)]
        estimate_cost: bool,
    },
    /// Generate Terraform files for a single CWE and write to disk
    DeployCwe {
        /// CWE identifier (e.g., "CWE-89" or "89")
        cwe_id: String,
        /// Output directory (default: ./output/<cwe-id>/)
        #[arg(short, long)]
        output_dir: Option<String>,
        /// Run terraform init + validate after generating
        #[arg(long)]
        validate: bool,
    },
    Eval {
        #[arg(short, long, default_value = "9")]
        level: u8,
    },
    Pipeline {
        name: String,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
    },
    /// Validate generated Terraform
    Validate {
        #[arg(default_value = "./deploy")]
        dir: String,
        #[arg(long)]
        all: bool,
    },
    /// Deploy a reference killchain to Azure
    DeployPipeline {
        chain_id: String,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        #[arg(short, long, default_value = "plan")]
        action: String,
        #[arg(long)]
        run_id: Option<String>,
    },
    /// Run a recipe workflow
    Recipe {
        #[command(subcommand)]
        action: RecipeAction,
    },
    /// Flashcard template library
    Flashcard {
        #[command(subcommand)]
        action: FlashcardAction,
    },
    /// Killchain library templates
    Library {
        #[command(subcommand)]
        action: LibraryAction,
    },
    /// Show validation feedback
    Feedback { cwe_id: Option<String> },
    /// OWASP Benchmark integration
    Owasp {
        #[command(subcommand)]
        action: OwaspAction,
    },
    /// Natural language attack scenario, pre-built pack, or pack management.
    Scenario {
        #[command(subcommand)]
        action: ScenarioAction,
    },
    /// Detection evaluation gym
    Gym {
        #[command(subcommand)]
        action: GymAction,
    },
    /// Investigate an Azure tenant for cloud weaknesses
    Investigate {
        #[command(subcommand)]
        action: InvestigateAction,
    },
    /// Self-improvement loop — gym-climbing
    Improve {
        #[command(subcommand)]
        action: ImproveAction,
    },
    /// OTEL observability dashboard
    Dashboard {
        #[command(subcommand)]
        action: DashboardAction,
    },
    /// Reporting tools (interactive SARIF dashboard, etc.)
    Report {
        #[command(subcommand)]
        action: ReportAction,
    },
    /// Interactive CWE browser: pick a category, inspect CWEs, and deploy
    Explore,
    /// CWE coverage report across catalog, terrain, scanner, and agents
    CweCoverage {
        /// Output format: table (default) or json
        #[arg(short, long, default_value = "table")]
        format: String,
    },
    /// Static scanner diagnostics (precision / recall / F1 metrics).
    Scanner {
        #[command(subcommand)]
        action: ScannerAction,
    },
    /// Apply remediation Terraform to a prior run and re-scan to verify.
    Remediate {
        #[command(subcommand)]
        action: RemediateAction,
    },
    /// Author new terrain + scanner rules for a CWE
    Rule {
        #[command(subcommand)]
        action: RuleAction,
    },
    /// Shift-left: scan a `terraform show -json plan.out` document for CWE findings.
    ScanPlan {
        /// Path to a terraform plan JSON document (output of `terraform show -json`).
        plan: std::path::PathBuf,
        /// Output format: text (default), json, sarif, github-pr-comment
        #[arg(long, default_value = "text")]
        format: String,
        /// Severity threshold at which scan-plan exits non-zero. Default: high.
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Optional file path to write rendered output to (default: stdout).
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// Continuous validation: re-run investigation on a schedule, snapshot
    /// results, and produce delta reports (new/resolved/regressions).
    Watch {
        /// Azure tenant ID to investigate
        tenant_id: String,
        /// Investigation pattern
        #[arg(short, long, default_value = "pipeline")]
        pattern: String,
        /// Azure subscription filter
        #[arg(short, long)]
        subscription: Option<String>,
        /// Interval between runs in seconds
        #[arg(short, long, default_value_t = 3600)]
        interval: u64,
        /// Directory to store validation snapshots
        #[arg(long, default_value = "./watch-snapshots")]
        snapshot_dir: String,
        /// Maximum snapshots to retain (0 = unlimited)
        #[arg(long, default_value_t = 100)]
        max_snapshots: usize,
        /// Run once and exit (useful in CI)
        #[arg(long)]
        once: bool,
        /// Use fabricated sample resources (demo/CI only)
        #[arg(long)]
        demo: bool,
    },
    /// Run the deploy-time shift-left HTTP webhook server (Event Grid → Defender).
    Serve {
        /// Bind address, e.g. 0.0.0.0:8080
        #[arg(long)]
        bind: std::net::SocketAddr,
        /// Subscription ID this server is scoped to
        #[arg(long)]
        subscription: String,
        /// ARM endpoint (override for sovereign clouds)
        #[arg(long, default_value = "https://management.azure.com")]
        arm_endpoint: String,
        /// Microsoft.Security/assessments API version
        #[arg(long, default_value = "2021-06-01")]
        assessments_api_version: String,
        /// Log assessment payloads instead of PUT-ing them
        #[arg(long)]
        dry_run: bool,
    },
}

pub use crate::cli_subactions::*;
