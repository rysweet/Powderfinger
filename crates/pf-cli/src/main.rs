use anyhow::Result;
use clap::Parser;

// Reset SIGPIPE to default so piped output (e.g. `powderfinger | head`)
// terminates cleanly instead of panicking with "Broken pipe".
#[cfg(unix)]
fn reset_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

mod attack_path_cmd;
mod aws_cmd;
mod azure_cmd;
mod chain_defs;
mod cli_args;
mod cli_subactions;
mod commands;
mod cost_cmd;
mod coverage_cmd;
mod dashboard_cmd;
mod deploy_cmd;
mod deploy_helpers;
mod dispatchers;
mod eval_runner;
mod explore_cmd;
mod explore_data;
mod feedback_cmd;
mod flashcard_cmd;
mod gym_cmd;
mod gym_ext_cmd;
mod improve_cmd;
mod investigate_aws_cmd;
mod investigate_chains_cmd;
mod investigate_cmd;
#[cfg(test)]
#[path = "investigate_cmd_tests.rs"]
mod investigate_cmd_tests;
mod investigate_format;
mod investigate_watch;
mod multi_chain_cmd;
mod owasp_cmd;
mod probe_cmd;
mod recipe_agent_maps;
mod recipe_agents;
mod recipe_bash;
pub mod recipe_cmd;
mod remediate_cmd;
mod remediate_history;
mod remediate_propose_cmd;
#[cfg(test)]
mod remediate_propose_cmd_tests;
mod remediate_stats_cmd;
mod report_cmd;
mod report_dashboard;
mod rule_cmd;
mod scan_plan_cmd;
mod scan_plan_format;
mod scan_plan_normalize;
mod scanner_cmd;
mod scenario_cmd;
mod scenario_pack_fetch;
mod scenario_pack_format;
mod scenario_pack_loader;
mod scenario_packs;
mod scenario_resolver;
mod semantic_cmd;
mod serve_cmd;
mod validate_cmd;
mod watch_cmd;

use cli_args::*;

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    reset_sigpipe();

    let cli = Cli::parse();

    let _otel_guard = if let Some(ref endpoint) = cli.otel_endpoint {
        let cfg = pf_otel::TelemetryConfig {
            endpoint: endpoint.clone(),
            service_name: "powderfinger".into(),
            ..pf_otel::TelemetryConfig::default()
        };
        match pf_otel::init_telemetry(&cfg) {
            Ok(guard) => {
                tracing::info!(endpoint, "OTEL telemetry initialized");
                Some(guard)
            }
            Err(e) => {
                eprintln!("Warning: OTEL init failed: {e}");
                tracing_subscriber::fmt()
                    .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                    .init();
                None
            }
        }
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .init();
        None
    };

    match cli.command {
        Commands::Analyze {
            input,
            semantic,
            top_k,
            format,
        } => {
            if let Some(q) = semantic {
                commands::analyze_semantic(&q, top_k, &format)?;
            } else {
                commands::analyze(&input)?;
            }
        }
        Commands::Generate { cwe_id, provider } => commands::generate(&cwe_id, &provider)?,
        Commands::Compose { cwe_ids, provider } => commands::compose(&cwe_ids, &provider)?,
        Commands::Deploy {
            cwe_ids,
            output_dir,
            apply,
            max_cost,
            estimate_cost,
        } => deploy_cmd::deploy(&cwe_ids, &output_dir, apply, max_cost, estimate_cost)?,
        Commands::DeployCwe {
            cwe_id,
            output_dir,
            validate,
        } => deploy_cmd::deploy_cwe(&cwe_id, output_dir.as_deref(), validate)?,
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
        Commands::Recipe { action } => dispatchers::dispatch_recipe(action).await?,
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
        Commands::Scenario { action } => match action {
            ScenarioAction::List => scenario_packs::list_packs(),
            ScenarioAction::Install { source } => {
                scenario_pack_loader::install(&source).await?;
            }
            ScenarioAction::Uninstall { name } => scenario_pack_loader::uninstall(&name)?,
            ScenarioAction::Info { name } => scenario_pack_loader::info(&name)?,
            ScenarioAction::Run {
                description,
                output_dir,
                action,
                provider,
                max_cost,
                estimate_cost,
            } => {
                if scenario_packs::find_pack(&description).is_some() {
                    if estimate_cost || max_cost.is_some() {
                        eprintln!(
                            "Note: --estimate-cost / --max-cost are not yet wired through \
scenario packs; pass them via `powderfinger scenario run \"<description>\"`."
                        );
                    }
                    scenario_packs::scenario(&description, &output_dir)?;
                } else {
                    scenario_cmd::run(
                        &description,
                        &output_dir,
                        &action,
                        &provider,
                        max_cost,
                        estimate_cost,
                    )?;
                }
            }
        },
        Commands::Gym { action } => dispatchers::dispatch_gym(action)?,
        Commands::Investigate { action } => match action {
            InvestigateAction::Run {
                tenant_id,
                pattern,
                subscription,
                output_dir,
                azure_config_dir,
                stream,
                format,
                output,
                resource_group,
                demo,
                cloud,
                require_agentic,
            } => {
                if cloud == "aws" {
                    investigate_aws_cmd::run(
                        &tenant_id,
                        &output_dir,
                        format.as_deref(),
                        output.as_deref(),
                        demo,
                    )?
                } else {
                    investigate_cmd::run(
                        &tenant_id,
                        &pattern,
                        subscription.as_deref(),
                        &output_dir,
                        azure_config_dir.as_deref(),
                        stream,
                        format.as_deref(),
                        output.as_deref(),
                        &resource_group,
                        demo,
                        require_agentic,
                    )
                    .await?
                }
            }
            InvestigateAction::Patterns => investigate_cmd::list_patterns(),
            InvestigateAction::History => investigate_cmd::history()?,
            InvestigateAction::Compare { baseline, current } => {
                investigate_cmd::compare(&baseline, &current)?
            }
            InvestigateAction::Chains { run_dir, format } => {
                investigate_chains_cmd::chains(&run_dir, &format)?
            }
            InvestigateAction::Watch {
                config,
                once,
                dispatch_binary,
                output_dir,
            } => {
                investigate_watch::watch(&config, once, dispatch_binary.as_deref(), &output_dir)
                    .await?
            }
        },
        Commands::Improve { action } => match action {
            ImproveAction::Run { target, agents_dir } => {
                improve_cmd::run_cycle(target, &agents_dir)?
            }
            ImproveAction::Climb {
                target,
                max_cycles,
                agents_dir,
            } => improve_cmd::climb(target, max_cycles, &agents_dir)?,
            ImproveAction::History => improve_cmd::show_history()?,
        },
        Commands::Dashboard { action } => match action {
            DashboardAction::Up => dashboard_cmd::up()?,
            DashboardAction::Down => dashboard_cmd::down()?,
            DashboardAction::Status => dashboard_cmd::status()?,
        },
        Commands::Report { action } => match action {
            ReportAction::Dashboard {
                sarif,
                output,
                open,
            } => report_cmd::dashboard(&sarif, &output, open)?,
            ReportAction::AttackPaths { cwe_ids, format } => {
                let fmt = attack_path_cmd::GraphFormat::from_str_loose(&format)?;
                attack_path_cmd::attack_paths(&cwe_ids, fmt)?;
            }
        },
        Commands::Explore => explore_cmd::explore()?,
        Commands::CweCoverage { format } => coverage_cmd::run(&format)?,
        Commands::Remediate { action } => dispatchers::dispatch_remediate(action).await?,
        Commands::Scanner { action } => scanner_cmd::run(action)?,
        Commands::Rule { action } => match action {
            RuleAction::New {
                cwe_id,
                resource,
                description,
                severity,
                dry_run,
                force,
            } => rule_cmd::new_rule(
                &cwe_id,
                &resource,
                description.as_deref(),
                &severity,
                dry_run,
                force,
            )?,
            RuleAction::List => rule_cmd::list_rules()?,
        },
        Commands::ScanPlan {
            plan,
            format,
            fail_on,
            output,
        } => {
            use std::str::FromStr;
            let fmt = scan_plan_format::OutputFormat::from_str(&format)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let sev = dispatchers::parse_severity(&fail_on)?;
            let args = scan_plan_cmd::ScanPlanArgs {
                plan,
                format: fmt,
                fail_on: sev,
                output,
            };
            let code = scan_plan_cmd::run(args).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            std::process::exit(code);
        }
        Commands::Watch {
            tenant_id,
            pattern,
            subscription,
            interval,
            snapshot_dir,
            max_snapshots,
            once,
            demo,
        } => {
            watch_cmd::watch(
                &tenant_id,
                subscription.as_deref(),
                &pattern,
                interval,
                &snapshot_dir,
                max_snapshots,
                once,
                demo,
            )
            .await?
        }
        Commands::Serve {
            bind,
            subscription,
            arm_endpoint,
            assessments_api_version,
            dry_run,
        } => {
            serve_cmd::run(
                bind,
                subscription,
                arm_endpoint,
                assessments_api_version,
                dry_run,
            )
            .await?
        }
    }
    Ok(())
}
