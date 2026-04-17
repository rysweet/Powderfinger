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
        input: String,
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
    Feedback {
        cwe_id: Option<String>,
    },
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
}

#[derive(Subcommand)]
pub enum RuleAction {
    /// Scaffold a new terrain rule, scanner rule, and fixture stubs for a CWE
    New {
        /// CWE identifier (e.g., "CWE-94" or "94")
        cwe_id: String,
        /// Azure resource type (e.g., "web_app", "storage_account", "key_vault")
        #[arg(long)]
        resource: String,
        /// Optional human description; defaults to the CWE name from the catalog
        #[arg(long)]
        description: Option<String>,
        /// Severity for the scanner rule: critical|high|medium|low
        #[arg(long, default_value = "medium")]
        severity: String,
        /// Show the plan without writing any files
        #[arg(long)]
        dry_run: bool,
        /// Allow scaffolding when terrain/scanner rules already exist for this CWE
        #[arg(long)]
        force: bool,
    },
    /// List all CWEs with their terrain/scanner/agent coverage tier
    List,
}

#[derive(Subcommand)]
pub enum RemediateAction {
    /// Apply remediation Terraform to a prior run and re-scan to verify.
    Run {
        /// Run identifier (alphanumeric + `_-`, max 64 chars)
        run_id: String,
        /// Parent directory holding the run subdirectory
        #[arg(short, long, default_value = "./output")]
        output_dir: String,
        /// Azure subscription ID exported as ARM_SUBSCRIPTION_ID during apply
        #[arg(long)]
        subscription: Option<String>,
        /// Emit the RemediationReport as JSON instead of a human summary
        #[arg(long)]
        json: bool,
    },
    /// Summarise success rates per CWE and template from history DB.
    Stats {
        /// Filter to a single CWE (e.g. CWE-89)
        #[arg(long)]
        cwe: Option<String>,
        /// Output format: table (default) or json
        #[arg(long, default_value = "table")]
        format: String,
        /// Override history DB path
        #[arg(long)]
        db: Option<String>,
    },
    /// Propose a remediation template for a CWE that has no coverage.
    Propose {
        /// Target CWE id (e.g. CWE-352)
        cwe_id: String,
        /// Override output path for the proposal
        #[arg(long)]
        output: Option<String>,
        /// Open $EDITOR on the proposal instead of printing it.
        #[arg(long)]
        edit: bool,
    },
}

#[derive(Subcommand)]
pub enum ScenarioAction {
    /// Resolve a description or built-in/external pack into Terraform.
    Run {
        /// Scenario description OR pack name (built-in or installed external).
        description: String,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        #[arg(short, long, default_value = "resolve")]
        action: String,
        /// Cloud provider: azure (default) or aws
        #[arg(long, default_value = "azure")]
        provider: String,
    },
    /// List built-in and installed external packs.
    List,
    /// Install an external pack from a URL or filesystem path.
    Install {
        /// http(s):// URL or path to a pack YAML file.
        source: String,
    },
    /// Remove an installed external pack by name.
    Uninstall { name: String },
    /// Print full metadata for a pack (built-in or external).
    Info { name: String },
}

#[derive(Subcommand)]
pub enum FlashcardAction {
    Generate {
        #[arg(short, long, default_value = "./data/flashcards")]
        output: String,
    },
    Stats,
}

#[derive(Subcommand)]
pub enum RecipeAction {
    List,
    Show {
        name: String,
    },
    Run {
        name: String,
        #[arg(short, long)]
        var: Vec<String>,
        #[arg(long)]
        execute: bool,
    },
}

#[derive(Subcommand)]
pub enum LibraryAction {
    List,
    Deploy {
        #[arg(required = true)]
        chain_ids: Vec<String>,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        #[arg(short, long, default_value = "dry-run")]
        action: String,
        #[arg(long)]
        run_id: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum OwaspAction {
    Coverage,
    Stats,
    Generate {
        query: String,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
    },
    List,
    Top10 {
        category: Option<String>,
    },
    Deploy {
        query: String,
        #[arg(short, long, default_value = "./deploy")]
        output_dir: String,
        #[arg(short, long, default_value = "generate")]
        action: String,
    },
    /// Query OWASP Benchmark v1.2 test cases by CWE or category
    Benchmark {
        /// CWE ID or category name to search for
        query: String,
    },
}

#[derive(Subcommand)]
pub enum GymAction {
    Level {
        level: u32,
    },
    All {
        #[arg(short, long, default_value = "15")]
        max: u32,
    },
    SecretChain,
    Negatives,
    Benchmark {
        #[arg(default_value = "all")]
        suite: String,
    },
    Improve,
    External {
        #[arg(default_value = "list")]
        source: String,
        #[arg(short, long)]
        repo_dir: Option<String>,
    },
    Apply {
        #[arg(short, long, default_value = "agents")]
        agents_dir: String,
    },
}

#[derive(Subcommand)]
pub enum InvestigateAction {
    /// Run investigation against an Azure tenant
    Run {
        tenant_id: String,
        #[arg(short, long, default_value = "pipeline")]
        pattern: String,
        #[arg(short, long)]
        subscription: Option<String>,
        #[arg(short, long, default_value = "./investigate")]
        output_dir: String,
        /// Path to Azure config dir (e.g., ~/.azure-cybergym11)
        #[arg(long)]
        azure_config_dir: Option<String>,
        /// Stream findings to stdout as they are discovered
        #[arg(long)]
        stream: bool,
        /// Output format (text|json|sarif|html). When set, writes a single
        /// formatted file to --output (if provided) or stdout instead of the
        /// default multi-file report bundle.
        #[arg(long)]
        format: Option<String>,
        /// Output file path for --format. Use "-" for stdout.
        #[arg(short = 'O', long = "output")]
        output: Option<String>,
        /// Filter enumeration to one or more resource groups (repeatable)
        #[arg(short = 'g', long = "resource-group")]
        resource_group: Vec<String>,
    },
    /// List available investigation patterns
    Patterns,
    /// List saved investigation snapshots
    History,
    /// Compare two investigation snapshots
    Compare {
        /// Baseline snapshot ID (or "latest" for most recent)
        baseline: String,
        /// Current snapshot ID
        current: String,
    },
    /// Correlate findings into killchains (nationfirst, ridgeline, OWASP).
    Chains {
        /// Run directory containing findings.json (or investigation-report.json).
        run_dir: String,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Watch Azure Activity Log and dispatch investigations on matches
    Watch {
        /// Path to watch config YAML (see examples/watch.yaml)
        #[arg(short, long)]
        config: String,
        /// Exit after the first dispatched investigation (useful in CI)
        #[arg(long)]
        once: bool,
        /// Override the powderfinger binary used for dispatch (defaults to argv[0])
        #[arg(long)]
        dispatch_binary: Option<String>,
        /// Output dir passed to each investigate run
        #[arg(short, long, default_value = "./investigate")]
        output_dir: String,
    },
}

#[derive(Subcommand)]
pub enum ImproveAction {
    /// Run a single improvement cycle
    Run {
        #[arg(short, long, default_value = "10")]
        target: u32,
        #[arg(short, long, default_value = "agents")]
        agents_dir: String,
    },
    /// Continuous climbing until target D-level
    Climb {
        #[arg(short, long, default_value = "12")]
        target: u32,
        #[arg(short, long, default_value = "10")]
        max_cycles: u32,
        #[arg(short, long, default_value = "agents")]
        agents_dir: String,
    },
    /// Show climb history
    History,
}

#[derive(Subcommand)]
pub enum DashboardAction {
    Up,
    Down,
    Status,
}

#[derive(Subcommand)]
pub enum ScannerAction {
    /// Compute per-rule precision / recall / F1 against the OWASP Benchmark corpus.
    Metrics {
        /// Output format: table (default), json, or markdown.
        #[arg(short, long, default_value = "table")]
        format: String,
        /// Optional path to write the report to instead of stdout.
        #[arg(short, long)]
        output: Option<String>,
        /// Override the benchmark corpus path (defaults search paths include
        /// data/owasp-benchmark/ and tests/fixtures/benchmark-subset.json).
        #[arg(long)]
        corpus: Option<String>,
    },
}
