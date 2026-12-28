//! `cfsmx-agent` CLI entry point (including native Windows Service SCM dispatcher).

use std::io::{self, BufWriter};

use anyhow::{Context, Result};
#[cfg(windows)]
use cfsmx_agent::cli::RunArgs;
use cfsmx_agent::cli::{
    normalize_legacy_args, parse_bool_flag, Cli, Command, ExportFormatArg, ReleaseChannel,
};
use cfsmx_agent::config_store::read_config;
use cfsmx_agent::daemon::{run_daemon, spawn_signal_shutdown};
use cfsmx_agent::doctor::{format_doctor_text, run_doctor};
use cfsmx_agent::migrate::run_default_migration;
use cfsmx_agent::paths::InstancePaths;
use cfsmx_agent::service::{
    detect_service_manager, install_service, query_service_status, uninstall_service,
};
use cfsmx_agent::updater::{current_exe_path, run_update};
use cfsmx_agent::{init_tls_provider, AGENT_BUILD_TARGET, AGENT_GIT_SHA, AGENT_VERSION};
use cfsmx_spool::{export_samples, ExportFormat, ExportOptions, SpoolConfig, SpoolStore};
use chrono::{DateTime, NaiveDate, Utc};
use clap::Parser;
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    init_tls_provider();
    let normalized = normalize_legacy_args(std::env::args());
    let cli = Cli::parse_from(normalized);

    let debug_enabled = match &cli.command {
        Command::Run(a) => a
            .common
            .debug
            .as_deref()
            .and_then(parse_bool_flag)
            .unwrap_or(false),
        _ => false,
    };
    init_tracing(debug_enabled);

    #[cfg(windows)]
    if let Command::Run(ref run_args) = cli.command {
        if run_args.windows_service {
            return run_as_windows_service(run_args);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")?;

    rt.block_on(dispatch(cli))
}

async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Run(args) => {
            let (_tx, rx) = spawn_signal_shutdown();
            Box::pin(run_daemon(&args, rx)).await
        }
        Command::Install(args) => install_service(&args),
        Command::Uninstall(args) => uninstall_service(&args),
        Command::Status(args) => {
            let paths = InstancePaths::for_command(
                &args.instance,
                args.config.as_deref(),
                args.spool_dir.as_deref(),
            )?;
            let manager = detect_service_manager(&paths);
            let status = query_service_status(&paths);
            println!("Service  : {} ({})", paths.service_name, manager.as_str());
            println!("State    : {status}");
            println!("Binary   : {}", paths.binary_file.display());
            println!("Config   : {}", paths.config_file.display());
            println!("Spool    : {}", paths.spool_dir.display());
            println!("Traffic  : {}", paths.traffic_file.display());
            if let Ok(cfg) = read_config(&paths.config_file) {
                println!(
                    "ServerID : {}",
                    if cfg.server_id.is_empty() {
                        "<auto-discovery>"
                    } else {
                        &cfg.server_id
                    }
                );
                if let Ok(panel) = url::Url::parse(&cfg.worker_url) {
                    println!("PanelURL : {}", panel.origin().ascii_serialization());
                }
                println!("Mode     : {}", cfg.connection_mode);
            }
            Ok(())
        }
        Command::Migrate(args) => {
            let paths = InstancePaths::resolve(&args.instance)?;
            match run_default_migration(
                args.source_dir.as_deref(),
                args.url.as_deref(),
                &paths,
                args.dry_run,
                !args.keep_legacy_service,
            )? {
                Some(report) => {
                    println!(
                        "Migrated legacy {} from {} -> {}",
                        report.legacy_service_name,
                        report.source_dir.display(),
                        report.target_config_file.display()
                    );
                    println!("Inherited SERVER_ID : {}", report.inherited_server_id);
                    println!(
                        "Inherited Monthly   : rx={} B, tx={} B",
                        report.inherited_monthly_rx, report.inherited_monthly_tx
                    );
                    println!("Legacy Stopped      : {}", report.legacy_service_stopped);
                    if !report.untouched_other_panels.is_empty() {
                        println!(
                            "Untouched other panels: {}",
                            report.untouched_other_panels.join(", ")
                        );
                    }
                }
                None => {
                    println!("No matching legacy cf-probe installation found.");
                }
            }
            Ok(())
        }
        Command::Doctor(args) => {
            let paths = InstancePaths::for_command(
                &args.instance,
                args.config.as_deref(),
                args.spool_dir.as_deref(),
            )?;
            let report = run_doctor(&paths).await;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_doctor_text(&report));
            }
            Ok(())
        }
        Command::Export(args) => {
            let paths = InstancePaths::for_command(
                &args.instance,
                args.config.as_deref(),
                args.spool_dir.as_deref(),
            )?;
            let spool_dir = paths.spool_dir;
            let store = SpoolStore::open(SpoolConfig::with_defaults(spool_dir))?;
            let from = args.from.as_deref().map(parse_utc_timestamp).transpose()?;
            let to = args.to.as_deref().map(parse_utc_timestamp).transpose()?;
            let format = match args.format {
                ExportFormatArg::Jsonl => ExportFormat::Jsonl,
                ExportFormatArg::Csv => ExportFormat::Csv,
            };
            let opts = ExportOptions { from, to, format };
            let summary = if let Some(out_path) = args.output {
                let file = cfsmx_storage::output(&out_path)?;
                export_samples(&store, &opts, BufWriter::new(file))?
            } else {
                let stdout = io::stdout();
                export_samples(&store, &opts, BufWriter::new(stdout.lock()))?
            };
            eprintln!(
                "Exported {} samples from {} shard(s).",
                summary.samples_exported, summary.shards_scanned
            );
            Ok(())
        }
        Command::Update(args) => {
            let paths = InstancePaths::resolve(&args.instance)?;
            let existing_cfg = read_config(&paths.config_file).ok();
            let channel = args.channel.unwrap_or_else(|| {
                if existing_cfg
                    .as_ref()
                    .is_some_and(|c| c.release_channel == "beta")
                {
                    ReleaseChannel::Beta
                } else {
                    ReleaseChannel::Stable
                }
            });
            let mirror = args
                .mirror
                .as_deref()
                .or_else(|| existing_cfg.as_ref().map(|c| c.update_proxy.as_str()))
                .unwrap_or("");
            let target_bin = if paths.binary_file.exists() {
                paths.binary_file
            } else {
                current_exe_path()?
            };
            let msg = run_update(
                &target_bin,
                channel,
                mirror,
                args.tag.as_deref(),
                args.dry_run,
            )
            .await?;
            println!("{msg}");
            Ok(())
        }
        Command::Version => {
            println!(
                "cfsmx-agent v{AGENT_VERSION} (commit={AGENT_GIT_SHA}, target={AGENT_BUILD_TARGET}, tls=rustls-ring, spool=gzip)"
            );
            Ok(())
        }
    }
}

fn parse_utc_timestamp(raw: &str) -> Result<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw.trim()) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d") {
        if let Some(dt) = date.and_hms_opt(0, 0, 0) {
            return Ok(dt.and_utc());
        }
    }
    anyhow::bail!("invalid timestamp '{raw}': use RFC 3339 or YYYY-MM-DD")
}

fn init_tracing(debug: bool) {
    let default_filter = if debug { "debug" } else { "info" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[cfg(windows)]
mod windows_scm {
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;

    use anyhow::{Context, Result};
    use cfsmx_agent::cli::RunArgs;
    use cfsmx_agent::daemon::run_daemon;
    use cfsmx_agent::paths::InstancePaths;
    use tokio::sync::watch;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    static RUN_ARGS: OnceLock<RunArgs> = OnceLock::new();

    define_windows_service!(ffi_service_main, windows_service_main);

    fn windows_service_main(_arguments: Vec<OsString>) {
        let Some(args) = RUN_ARGS.get().cloned() else {
            return;
        };
        let service_name = InstancePaths::resolve(&args.common.instance)
            .map_or_else(|_| "cfsmx-agent".to_owned(), |p| p.service_name);

        let (tx, rx) = watch::channel(false);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let Ok(status_handle) = service_control_handler::register(&service_name, event_handler)
        else {
            return;
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let exit_code = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => u32::from(rt.block_on(run_daemon(&args, rx)).is_err()),
            Err(_) => 1,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    pub fn run(run_args: &RunArgs) -> Result<()> {
        let _ = RUN_ARGS.set(run_args.clone());
        let service_name = InstancePaths::resolve(&run_args.common.instance)
            .map_or_else(|_| "cfsmx-agent".to_owned(), |p| p.service_name);
        service_dispatcher::start(service_name, ffi_service_main)
            .context("failed starting Windows service dispatcher")
    }
}

#[cfg(windows)]
fn run_as_windows_service(run_args: &RunArgs) -> Result<()> {
    windows_scm::run(run_args)
}
