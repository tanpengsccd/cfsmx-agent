//! Safe legacy `cf-probe` detection and migration preserving `SERVER_ID`, `SECRET`, `WORKER_URL`,
//! and monthly traffic without ever touching coexisting instances pointing to other panels.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use cfsmx_collect::{
    normalize_migrated_period_start, parse_legacy_traffic_dat, TrafficLedger, TrafficState,
};
use cfsmx_protocol::AgentConfig;
use chrono::Local;
use tracing::{info, warn};
use url::Url;

use crate::config_store::{read_config, write_config};
use crate::paths::{default_legacy_cf_probe_roots, InstancePaths};

/// Discovered legacy `cf-probe` installation candidate.
#[derive(Debug, Clone)]
pub struct LegacyInstallation {
    /// Legacy service identifier (e.g. `cf-probe` or `cf-probe-panel2`).
    pub service_name: String,
    /// Directory containing legacy `config.conf`.
    pub config_dir: PathBuf,
    /// Full path to legacy `config.conf`.
    pub config_file: PathBuf,
    /// Optional legacy traffic state file (`traffic.dat` or `traffic.json`).
    pub traffic_file: Option<PathBuf>,
    /// Parsed legacy configuration.
    pub config: AgentConfig,
    /// Parsed legacy monthly traffic state, if found.
    pub traffic: Option<TrafficState>,
}

/// Result of executing a legacy migration.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    /// Matched legacy installation that was migrated.
    pub source_dir: PathBuf,
    /// Legacy service name.
    pub legacy_service_name: String,
    /// Destination `config.conf` path.
    pub target_config_file: PathBuf,
    /// Destination `traffic.json` path.
    pub target_traffic_file: PathBuf,
    /// Inherited `SERVER_ID`.
    pub inherited_server_id: String,
    /// Inherited monthly RX/TX bytes.
    pub inherited_monthly_rx: u64,
    pub inherited_monthly_tx: u64,
    /// Whether legacy service was stopped & disabled.
    pub legacy_service_stopped: bool,
    /// Other non-matching legacy instances that were intentionally left untouched.
    pub untouched_other_panels: Vec<String>,
}

/// Normalizes a panel URL for safe equality matching (scheme + host + port + trimmed path).
#[must_use]
pub fn normalize_panel_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port().map_or_else(String::new, |p| format!(":{p}"));
    let path = parsed.path().trim_end_matches('/');
    Some(format!("{scheme}://{host}{port}{path}"))
}

/// Scans `search_roots` for legacy `cf-probe` and `cf-probe-*` installations.
#[must_use]
pub fn discover_legacy_installations(search_roots: &[PathBuf]) -> Vec<LegacyInstallation> {
    let mut found = Vec::new();
    let mut seen_dirs = Vec::new();

    for root in search_roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let normalized_name = name.strip_prefix('.').unwrap_or(name);
            if normalized_name != "cf-probe" && !normalized_name.starts_with("cf-probe-") {
                continue;
            }
            let config_file = path.join("config.conf");
            if !config_file.is_file() {
                continue;
            }
            if seen_dirs.contains(&path) {
                continue;
            }
            seen_dirs.push(path.clone());

            let Ok(config) = read_config(&config_file) else {
                continue;
            };
            let (traffic_file, traffic) = load_legacy_traffic(&path, normalized_name);
            found.push(LegacyInstallation {
                service_name: normalized_name.to_owned(),
                config_dir: path,
                config_file,
                traffic_file,
                config,
                traffic,
            });
        }
    }

    found.sort_by(|a, b| a.service_name.cmp(&b.service_name));
    found
}

fn load_legacy_traffic(dir: &Path, service_name: &str) -> (Option<PathBuf>, Option<TrafficState>) {
    let candidates = [
        dir.join("traffic.dat"),
        dir.join("traffic.json"),
        if service_name == "cf-probe" {
            PathBuf::from("/var/lib/cf-probe/traffic.dat")
        } else {
            PathBuf::new()
        },
    ];
    for candidate in candidates {
        if candidate.as_os_str().is_empty() || !candidate.is_file() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&candidate) {
            let state = if raw.trim_start().starts_with('{') {
                serde_json::from_str::<TrafficState>(&raw).ok()
            } else if raw.lines().any(|line| {
                line.split_once('=').is_some_and(|(key, value)| {
                    matches!(key.trim(), "RX_PERIOD" | "TX_PERIOD")
                        && value.trim().trim_matches('"').parse::<u64>().is_ok()
                })
            }) {
                Some(parse_legacy_traffic_dat(&raw))
            } else {
                None
            };
            if let Some(st) = state {
                return (Some(candidate), Some(st));
            }
        }
    }
    (None, None)
}

/// Discovers and migrates a matching legacy `cf-probe` installation into `target_paths`.
///
/// Only migrates a legacy installation whose `WORKER_URL` matches `target_panel_url`
/// (or when `explicit_source_dir` is specified). Coexisting installations pointing to
/// different panels are NEVER modified or stopped.
pub fn migrate_matching_legacy(
    search_roots: &[PathBuf],
    explicit_source_dir: Option<&Path>,
    target_panel_url: Option<&str>,
    target_paths: &InstancePaths,
    dry_run: bool,
    stop_legacy_service: bool,
) -> Result<Option<MigrationReport>> {
    let candidates = if let Some(src) = explicit_source_dir {
        let cfg_file = src.join("config.conf");
        if !cfg_file.is_file() {
            anyhow::bail!("no legacy config.conf found in {}", src.display());
        }
        let service_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .map_or("cf-probe", |s| s.strip_prefix('.').unwrap_or(s))
            .to_owned();
        let config = read_config(&cfg_file)?;
        let (traffic_file, traffic) = load_legacy_traffic(src, &service_name);
        vec![LegacyInstallation {
            service_name,
            config_dir: src.to_path_buf(),
            config_file: cfg_file,
            traffic_file,
            config,
            traffic,
        }]
    } else {
        discover_legacy_installations(search_roots)
    };

    if candidates.is_empty() {
        return Ok(None);
    }

    let wanted_url = target_panel_url.and_then(normalize_panel_url);
    let mut matched: Option<LegacyInstallation> = None;
    let mut untouched = Vec::new();

    for cand in candidates {
        let cand_url = normalize_panel_url(&cand.config.worker_url);
        let is_match = match (&wanted_url, &cand_url) {
            (Some(want), Some(have)) => want == have,
            (None, _) if explicit_source_dir.is_some() => true,
            _ => false,
        };
        if is_match && matched.is_none() {
            matched = Some(cand);
        } else {
            untouched.push(format!(
                "{} ({})",
                cand.service_name, cand.config.worker_url
            ));
        }
    }

    let Some(legacy) = matched else {
        return Ok(None);
    };

    let (rx_monthly, tx_monthly) = legacy
        .traffic
        .as_ref()
        .map_or((0, 0), |t| (t.rx_period, t.tx_period));

    let target_traffic_file = crate::destination::Destination::from_config(&legacy.config)
        .map_or_else(
            || target_paths.traffic_file.clone(),
            |owner| owner.traffic_file(&target_paths.traffic_file),
        );
    let mut legacy_stopped = false;
    if !dry_run {
        anyhow::ensure!(
            !legacy.config.worker_url.trim().is_empty()
                && fs::symlink_metadata(&legacy.config_dir)?.is_dir(),
            "迁移来源无效"
        );
        if legacy.traffic.is_some() {
            anyhow::ensure!(
                !target_traffic_file.try_exists()?
                    && !target_traffic_file
                        .with_extension("json.bak")
                        .try_exists()?,
                "目标账本已存在，拒绝覆盖，请先核对月账"
            );
        }
        cfsmx_storage::protect(&legacy.config_file)?;
        if let Some(path) = &legacy.traffic_file {
            cfsmx_storage::protect(path)?;
        }
        let mut migrated_cfg = legacy.config.clone();
        "none".clone_into(&mut migrated_cfg.config_md5);
        write_config(&target_paths.config_file, &migrated_cfg).with_context(|| {
            format!(
                "failed to write migrated config to {}",
                target_paths.config_file.display()
            )
        })?;

        if let Some(mut traffic_state) = legacy.traffic.clone() {
            normalize_migrated_period_start(
                &mut traffic_state,
                legacy.config.reset_day,
                &Local::now(),
            );
            let mut ledger = TrafficLedger::from_state(&target_traffic_file, traffic_state);
            ledger.flush().with_context(|| {
                format!(
                    "failed to write migrated traffic ledger to {}",
                    target_traffic_file.display()
                )
            })?;
        }

        if stop_legacy_service {
            legacy_stopped = stop_and_disable_legacy_service(&legacy.service_name);
        }

        info!(
            legacy_service = %legacy.service_name,
            server_id = %legacy.config.server_id,
            rx_monthly,
            tx_monthly,
            stopped = legacy_stopped,
            "migrated legacy cf-probe installation"
        );
    }

    Ok(Some(MigrationReport {
        source_dir: legacy.config_dir,
        legacy_service_name: legacy.service_name,
        target_config_file: target_paths.config_file.clone(),
        target_traffic_file,
        inherited_server_id: legacy.config.server_id,
        inherited_monthly_rx: rx_monthly,
        inherited_monthly_tx: tx_monthly,
        legacy_service_stopped: legacy_stopped,
        untouched_other_panels: untouched,
    }))
}

/// Runs migration using platform default legacy `cf-probe` roots.
pub fn run_default_migration(
    explicit_source_dir: Option<&Path>,
    target_panel_url: Option<&str>,
    target_paths: &InstancePaths,
    dry_run: bool,
    stop_legacy_service: bool,
) -> Result<Option<MigrationReport>> {
    let roots = default_legacy_cf_probe_roots();
    migrate_matching_legacy(
        &roots,
        explicit_source_dir,
        target_panel_url,
        target_paths,
        dry_run,
        stop_legacy_service,
    )
}

fn stop_and_disable_legacy_service(service_name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/run/systemd/system").exists() {
            let unit = format!("{service_name}.service");
            let stop_ok = std::process::Command::new("systemctl")
                .args(["stop", &unit])
                .status()
                .is_ok_and(|s| s.success());
            let _ = std::process::Command::new("systemctl")
                .args(["disable", &unit])
                .status();
            if !stop_ok {
                warn!(unit = %unit, "systemctl stop returned non-zero (legacy service may already be stopped)");
            }
            return stop_ok;
        }
        if std::path::Path::new("/sbin/openrc-run").exists() {
            let stop_ok = std::process::Command::new("rc-service")
                .args([service_name, "stop"])
                .status()
                .is_ok_and(|s| s.success());
            let _ = std::process::Command::new("rc-update")
                .args(["del", service_name, "default"])
                .status();
            if !stop_ok {
                warn!(service = %service_name, "rc-service stop returned non-zero");
            }
            return stop_ok;
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let label = format!("com.cfsm.{service_name}");
        let plist = format!("/Library/LaunchDaemons/{label}.plist");
        let stopped = std::process::Command::new("launchctl")
            .args(["bootout", "system", &plist])
            .status()
            .is_ok_and(|s| s.success());
        if !stopped {
            warn!(label = %label, "launchctl bootout returned non-zero (service may already be stopped)");
        }
        stopped
    }

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("schtasks")
            .args(["/End", "/TN", service_name])
            .status();
        let disabled = std::process::Command::new("schtasks")
            .args(["/Change", "/TN", service_name, "/DISABLE"])
            .status()
            .is_ok_and(|s| s.success());
        if !disabled {
            warn!(service = %service_name, "could not disable legacy Windows scheduled task");
        }
        disabled
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = service_name;
        false
    }
}
