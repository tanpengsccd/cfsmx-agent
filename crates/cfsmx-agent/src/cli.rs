//! CLI argument parsing supporting both modern `--flag` and legacy Go `-flag=value` syntax.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Lightweight cross-platform Rust probe agent for CFSMX.
#[derive(Debug, Parser)]
#[command(
    name = "cfsmx-agent",
    version,
    about = "Cross-platform Rust probe agent for CFSMX"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the probe agent in the foreground (or as a system service).
    Run(RunArgs),
    /// Install and start the agent as an OS service (auto-migrates matching legacy cf-probe).
    Install(InstallArgs),
    /// Stop and remove the installed agent service.
    Uninstall(UninstallArgs),
    /// Display service and configuration status.
    Status(InstanceArgs),
    /// Detect and migrate a matching legacy `cf-probe` installation.
    Migrate(MigrateArgs),
    /// Run read-only diagnostics (panel HTTP/WSS, clock skew, permissions, disk %, GPU).
    Doctor(DoctorArgs),
    /// Export locally spooled offline samples to JSONL or CSV.
    Export(ExportArgs),
    /// Check for updates and atomically self-update with automatic `.prev` rollback.
    Update(UpdateArgs),
    /// Print version, commit SHA, target triple, and enabled features.
    Version,
}

/// Shared connection and runtime overrides compatible with legacy `-flag=val` options.
#[derive(Debug, Clone, Args, Default)]
pub struct ConnectionFlags {
    /// Server UUID (leave empty for panel auto-discovery).
    #[arg(long)]
    pub id: Option<String>,
    /// Panel API secret.
    #[arg(long)]
    pub secret: Option<String>,
    /// Panel update endpoint URL (e.g. `https://example.com/update` or `/u/<custom>`).
    #[arg(long)]
    pub url: Option<String>,
    /// Explicit node display name used during auto-discovery.
    #[arg(long)]
    pub name: Option<String>,
    /// Custom User-Agent header (default `cfsm`).
    #[arg(long)]
    pub ua: Option<String>,
    /// Enable (`1`/`true`) or disable (`0`/`false`) automatic self-update.
    #[arg(long)]
    pub auto_update: Option<String>,
    /// Named instance slug for multi-panel coexistence.
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Local source IP address to bind for latency probes.
    #[arg(long)]
    pub ping_source: Option<String>,
    /// Comma-separated network interfaces to monitor.
    #[arg(long)]
    pub interface: Option<String>,
    /// Explicit release download mirror base URL.
    #[arg(long)]
    pub mirror: Option<String>,
    /// Release channel (`stable` or `beta`).
    #[arg(long)]
    pub channel: Option<ReleaseChannel>,
    /// Explicit config file path override.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// 显式指定本实例的离线数据目录。
    #[arg(long)]
    pub spool_dir: Option<PathBuf>,
    /// Optional explicit backfill endpoint URL override.
    #[arg(long)]
    pub backfill_url: Option<String>,
    /// Enable debug logging (`1`/`true`).
    #[arg(long)]
    pub debug: Option<String>,
}

/// Arguments for `run`.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub common: ConnectionFlags,
    /// Run under Windows Service Control Manager (internal flag set by service registration).
    #[arg(long, default_value_t = false, hide = true)]
    pub windows_service: bool,
}

/// Conflict resolution policy when installing onto a host with an existing instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ConflictPolicy {
    /// Overwrite the existing installation config and restart service.
    #[default]
    Overwrite,
    /// Refuse overwriting default instance and require `-instance=<slug>` coexistence.
    Coexist,
    /// Abort installation if an existing config or service is detected.
    Abort,
}

/// Release channel for updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ReleaseChannel {
    /// Stable releases (`vX.Y.Z`).
    #[default]
    Stable,
    /// Pre-release beta builds (`vX.Y.Z-beta.N`).
    Beta,
}

impl ReleaseChannel {
    /// Returns `"stable"` or `"beta"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

/// Arguments for `install`.
#[derive(Debug, Clone, Args)]
pub struct InstallArgs {
    #[command(flatten)]
    pub common: ConnectionFlags,
    /// Conflict handling policy when an existing installation is present.
    #[arg(long, value_enum, default_value_t = ConflictPolicy::Overwrite)]
    pub on_conflict: ConflictPolicy,
    /// Skip automatic migration from matching legacy `cf-probe` installation.
    #[arg(long, default_value_t = false)]
    pub no_migrate: bool,
}

/// Arguments for `uninstall`.
#[derive(Debug, Clone, Args)]
pub struct UninstallArgs {
    /// Named instance slug (empty = default instance).
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Purge config and local offline spool directory as well.
    #[arg(long, default_value_t = false)]
    pub purge: bool,
}

/// Shared instance selector for `status`.
#[derive(Debug, Clone, Args)]
pub struct InstanceArgs {
    /// Named instance slug (empty = default instance).
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Explicit config file path override.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// 显式指定本实例的离线数据目录。
    #[arg(long)]
    pub spool_dir: Option<PathBuf>,
}

/// Arguments for `migrate`.
#[derive(Debug, Clone, Args)]
pub struct MigrateArgs {
    /// Target panel URL to match against legacy `cf-probe` installations.
    #[arg(long)]
    pub url: Option<String>,
    /// Explicit legacy `cf-probe` config directory to migrate from.
    #[arg(long)]
    pub source_dir: Option<PathBuf>,
    /// Target `cfsmx-agent` instance slug.
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Dry-run: report what would be migrated without modifying files or stopping services.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Keep legacy `cf-probe` service running instead of stopping/disabling it.
    #[arg(long, default_value_t = false)]
    pub keep_legacy_service: bool,
}

/// Arguments for `doctor`.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Named instance slug.
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Explicit config file path override.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// 显式指定本实例的离线数据目录。
    #[arg(long)]
    pub spool_dir: Option<PathBuf>,
    /// Output machine-readable JSON report.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Output format for `export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ExportFormatArg {
    /// Newline-delimited JSON.
    #[default]
    Jsonl,
    /// Comma-separated values.
    Csv,
}

/// Arguments for `export`.
#[derive(Debug, Clone, Args)]
pub struct ExportArgs {
    /// Named instance slug.
    #[arg(long, default_value = "")]
    pub instance: String,
    /// 与 run 命令使用同一配置路径。
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Explicit spool directory override.
    #[arg(long)]
    pub spool_dir: Option<PathBuf>,
    /// Inclusive UTC start timestamp (RFC 3339 or `YYYY-MM-DD`).
    #[arg(long)]
    pub from: Option<String>,
    /// Inclusive UTC end timestamp (RFC 3339 or `YYYY-MM-DD`).
    #[arg(long)]
    pub to: Option<String>,
    /// Output format (`jsonl` or `csv`).
    #[arg(long, value_enum, default_value_t = ExportFormatArg::Jsonl)]
    pub format: ExportFormatArg,
    /// Output file path (defaults to stdout).
    #[arg(long, short)]
    pub output: Option<PathBuf>,
}

/// Arguments for `update`.
#[derive(Debug, Clone, Args)]
pub struct UpdateArgs {
    /// Named instance slug.
    #[arg(long, default_value = "")]
    pub instance: String,
    /// Release channel (`stable` or `beta`).
    #[arg(long, value_enum)]
    pub channel: Option<ReleaseChannel>,
    /// Explicit mirror base URL override.
    #[arg(long)]
    pub mirror: Option<String>,
    /// Check available release and verify download metadata without replacing the binary.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Explicit target version tag (e.g. `v0.1.0-beta.1`) instead of querying latest release.
    #[arg(long)]
    pub tag: Option<String>,
}

/// Normalizes Go-style single-dash flags (`-secret=...`, `-url=...`, `-auto_update=1`, etc.)
/// into standard `--flag=value` forms for `clap`.
#[must_use]
pub fn normalize_legacy_args<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    const LEGACY_LONG_FLAGS: &[&str] = &[
        "id",
        "secret",
        "url",
        "name",
        "ua",
        "auto_update",
        "instance",
        "ping_source",
        "interface",
        "mirror",
        "channel",
        "config",
        "backfill_url",
        "debug",
        "on_conflict",
        "source_dir",
        "spool_dir",
        "dry_run",
        "install_ghproxy",
    ];

    let mut out = Vec::new();
    for raw in args {
        let arg = raw.into();
        if let Some(stripped) = arg.strip_prefix('-') {
            if !stripped.starts_with('-') && !stripped.is_empty() {
                let (key, rest) = match stripped.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (stripped, None),
                };
                if LEGACY_LONG_FLAGS.contains(&key) {
                    let mapped = match key {
                        "install_ghproxy" => "mirror",
                        "auto_update" => "auto-update",
                        "ping_source" => "ping-source",
                        "backfill_url" => "backfill-url",
                        "on_conflict" => "on-conflict",
                        "source_dir" => "source-dir",
                        "spool_dir" => "spool-dir",
                        "dry_run" => "dry-run",
                        other => other,
                    };
                    match rest {
                        Some(v) => out.push(format!("--{mapped}={v}")),
                        None => out.push(format!("--{mapped}")),
                    }
                    continue;
                }
            }
        }
        out.push(arg);
    }
    out
}

/// Parses boolean string flags (`1`, `true`, `yes`, `on` vs `0`, `false`, `no`, `off`).
#[must_use]
pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_single_dash_flags_and_modern_flags() {
        let raw = vec![
            "cfsmx-agent",
            "run",
            "-secret=demo_secret_placeholder",
            "-url=https://example.com/update",
            "-name=node-a",
            "-ua=cfsm",
            "-auto_update=1",
            "-instance=edge1",
            "-ping_source=198.51.100.10",
            "-interface=eth0",
            "--mirror=https://mirror.example.com",
            "--channel=beta",
        ];
        let normalized = normalize_legacy_args(raw);
        let parsed = Cli::try_parse_from(normalized).expect("cli should parse");
        match parsed.command {
            Command::Run(args) => {
                assert_eq!(
                    args.common.secret.as_deref(),
                    Some("demo_secret_placeholder")
                );
                assert_eq!(
                    args.common.url.as_deref(),
                    Some("https://example.com/update")
                );
                assert_eq!(args.common.name.as_deref(), Some("node-a"));
                assert_eq!(args.common.auto_update.as_deref(), Some("1"));
                assert_eq!(args.common.instance, "edge1");
                assert_eq!(args.common.ping_source.as_deref(), Some("198.51.100.10"));
                assert_eq!(args.common.interface.as_deref(), Some("eth0"));
                assert_eq!(
                    args.common.mirror.as_deref(),
                    Some("https://mirror.example.com")
                );
                assert_eq!(args.common.channel, Some(ReleaseChannel::Beta));
            }
            other => panic!("unexpected command {other:?}"),
        }
    }
}
