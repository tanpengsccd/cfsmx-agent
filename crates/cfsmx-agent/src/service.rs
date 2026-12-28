//! Cross-platform OS service management: Linux (systemd + `OpenRC`), macOS (launchd),
//! and Windows (native Service Control Manager + `sc.exe`).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use cfsmx_protocol::AgentConfig;
use tracing::info;

use crate::cli::{ConflictPolicy, InstallArgs, UninstallArgs};
use crate::config_store::{read_config, write_config};
use crate::migrate::run_default_migration;
use crate::paths::InstancePaths;

/// Detected host service manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceManager {
    Systemd,
    SystemdUser,
    OpenRc,
    Launchd,
    WindowsScm,
    ForegroundOnly,
}

impl ServiceManager {
    /// Human-readable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::SystemdUser => "systemd-user",
            Self::OpenRc => "openrc",
            Self::Launchd => "launchd",
            Self::WindowsScm => "windows-scm",
            Self::ForegroundOnly => "foreground",
        }
    }
}

/// Detects the active service manager for `paths`.
#[must_use]
pub fn detect_service_manager(paths: &InstancePaths) -> ServiceManager {
    #[cfg(target_os = "windows")]
    {
        let _ = paths;
        ServiceManager::WindowsScm
    }
    #[cfg(target_os = "macos")]
    {
        let _ = paths;
        ServiceManager::Launchd
    }
    #[cfg(target_os = "linux")]
    {
        if paths.user_mode {
            if Path::new("/run/systemd/system").exists() {
                return ServiceManager::SystemdUser;
            }
            return ServiceManager::ForegroundOnly;
        }
        if Path::new("/run/systemd/system").exists() {
            return ServiceManager::Systemd;
        }
        if Path::new("/etc/alpine-release").exists() || Path::new("/sbin/openrc-run").exists() {
            return ServiceManager::OpenRc;
        }
        ServiceManager::ForegroundOnly
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = paths;
        ServiceManager::ForegroundOnly
    }
}

/// Renders the Linux systemd unit file for `paths`.
#[must_use]
pub fn render_systemd_unit(paths: &InstancePaths) -> String {
    let instance_arg = if paths.instance.is_empty() {
        String::new()
    } else {
        format!(" --instance={}", paths.instance)
    };
    let user_block = if paths.user_mode {
        "WantedBy=default.target"
    } else {
        "WantedBy=multi-user.target"
    };
    format!(
        "[Unit]\n\
         Description=CFSMX Cross-Platform Rust Probe Agent ({service})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} run{instance_arg} --config={cfg}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         KillSignal=SIGTERM\n\
         TimeoutStopSec=15\n\
         StandardOutput=journal\n\
         StandardError=journal\n\
         SyslogIdentifier={service}\n\n\
         [Install]\n\
         {user_block}\n",
        service = paths.service_name,
        bin = paths.binary_file.display(),
        cfg = paths.config_file.display(),
    )
}

/// Renders the Alpine Linux `OpenRC` script for `paths`.
#[must_use]
pub fn render_openrc_script(paths: &InstancePaths) -> String {
    let instance_arg = if paths.instance.is_empty() {
        String::new()
    } else {
        format!(" --instance={}", paths.instance)
    };
    format!(
        "#!/sbin/openrc-run\n\n\
         name=\"CFSMX Probe Agent ({service})\"\n\
         description=\"CFSMX Cross-Platform Rust Probe Agent\"\n\
         command=\"{bin}\"\n\
         command_args=\"run{instance_arg} --config={cfg}\"\n\
         pidfile=\"/run/{service}.pid\"\n\
         retry=\"SIGTERM/15\"\n\
         supervisor=supervise-daemon\n\
         output_log=\"{log}\"\n\
         error_log=\"{log}\"\n\n\
         depend() {{\n    need net\n    after network\n}}\n",
        service = paths.service_name,
        bin = paths.binary_file.display(),
        cfg = paths.config_file.display(),
        log = paths.log_file.display(),
    )
}

/// Renders the macOS launchd plist XML for `paths`.
#[must_use]
pub fn render_launchd_plist(paths: &InstancePaths) -> String {
    let mut args_xml = format!(
        "        <string>{}</string>\n        <string>run</string>\n        <string>--config={}</string>\n",
        paths.binary_file.display(),
        paths.config_file.display()
    );
    if !paths.instance.is_empty() {
        let _ = writeln!(
            args_xml,
            "        <string>--instance={}</string>",
            paths.instance
        );
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>Label</key>\n\
             <string>{label}</string>\n\
             <key>ProgramArguments</key>\n\
             <array>\n\
         {args_xml}\
             </array>\n\
             <key>RunAtLoad</key>\n\
             <true/>\n\
             <key>KeepAlive</key>\n\
             <dict>\n\
                 <key>SuccessfulExit</key>\n\
                 <false/>\n\
             </dict>\n\
             <key>StandardOutPath</key>\n\
             <string>{log}</string>\n\
             <key>StandardErrorPath</key>\n\
             <string>{log}</string>\n\
         </dict>\n\
         </plist>\n",
        label = paths.launchd_label,
        log = paths.log_file.display(),
    )
}

/// Installs the binary, config, optional legacy migration, and OS service.
pub fn install_service(args: &InstallArgs) -> Result<()> {
    let mut paths = InstancePaths::resolve(&args.common.instance)?;
    if let Some(cfg_override) = &args.common.config {
        paths = paths.with_config_override(cfg_override);
    }

    // Conflict policy enforcement
    if paths.config_file.exists() {
        match args.on_conflict {
            ConflictPolicy::Abort => {
                bail!(
                    "existing installation found at {} (--on-conflict=abort)",
                    paths.config_file.display()
                );
            }
            ConflictPolicy::Coexist if paths.instance.is_empty() => {
                bail!(
                    "default instance already exists at {}; pass -instance=<slug> to coexist",
                    paths.config_file.display()
                );
            }
            ConflictPolicy::Overwrite | ConflictPolicy::Coexist => {}
        }
    }

    // Automatic safe migration from matching legacy cf-probe if requested & target config doesn't exist
    if !args.no_migrate && !paths.config_file.exists() {
        if let Ok(Some(report)) =
            run_default_migration(None, args.common.url.as_deref(), &paths, false, true)
        {
            info!(
                legacy = %report.legacy_service_name,
                server_id = %report.inherited_server_id,
                "auto-migrated matching legacy cf-probe before install"
            );
        }
    }

    let mut cfg = if paths.config_file.exists() {
        read_config(&paths.config_file)?
    } else {
        AgentConfig::default()
    };
    apply_cli_overrides(&mut cfg, &args.common)?;
    if let Some(dir) = &args.common.spool_dir {
        paths.set_cli_spool_dir(dir)?;
        cfg.spool_dir = Some(paths.spool_dir.clone());
    } else if let Some(dir) = &cfg.spool_dir {
        paths.set_spool_dir(dir)?;
    }
    if cfg.secret.trim().is_empty() || cfg.worker_url.trim().is_empty() {
        bail!("install requires -secret and -url (unless inherited from existing config or legacy cf-probe)");
    }

    // Install binary to target location
    let current_exe = std::env::current_exe().context("cannot determine current executable")?;
    if current_exe != paths.binary_file {
        if let Some(parent) = paths.binary_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_bin = paths.binary_file.with_extension("install.tmp");
        fs::copy(&current_exe, &tmp_bin)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))?;
        }
        fs::rename(&tmp_bin, &paths.binary_file)?;
    }

    cfsmx_storage::create_dir(&paths.spool_dir)?;
    write_config(&paths.config_file, &cfg)?;

    let manager = detect_service_manager(&paths);
    match manager {
        ServiceManager::Systemd => {
            write_text(
                &paths.systemd_unit_file,
                &render_systemd_unit(&paths),
                0o644,
            )?;
            run_checked("systemctl", &["daemon-reload"])?;
            let unit = format!("{}.service", paths.service_name);
            run_checked("systemctl", &["enable", &unit])?;
            run_checked("systemctl", &["restart", &unit])?;
            run_checked("systemctl", &["is-active", "--quiet", &unit])?;
        }
        ServiceManager::SystemdUser => {
            write_text(
                &paths.systemd_unit_file,
                &render_systemd_unit(&paths),
                0o644,
            )?;
            run_checked("systemctl", &["--user", "daemon-reload"])?;
            let unit = format!("{}.service", paths.service_name);
            run_checked("systemctl", &["--user", "enable", &unit])?;
            run_checked("systemctl", &["--user", "restart", &unit])?;
            run_checked("systemctl", &["--user", "is-active", "--quiet", &unit])?;
        }
        ServiceManager::OpenRc => {
            write_text(
                &paths.openrc_script_file,
                &render_openrc_script(&paths),
                0o755,
            )?;
            run_checked("rc-update", &["add", &paths.service_name, "default"])?;
            run_checked("rc-service", &[&paths.service_name, "restart"])?;
        }
        ServiceManager::Launchd => {
            write_text(
                &paths.launchd_plist_file,
                &render_launchd_plist(&paths),
                0o644,
            )?;
            let domain = launchd_domain(&paths);
            let plist = paths.launchd_plist_file.to_string_lossy().into_owned();
            let _ = Command::new("launchctl")
                .args(["bootout", &domain, &plist])
                .status();
            run_checked("launchctl", &["bootstrap", &domain, &plist])?;
        }
        ServiceManager::WindowsScm => {
            install_windows_scm_service(&paths)?;
        }
        ServiceManager::ForegroundOnly => {
            info!(
                config = %paths.config_file.display(),
                "no supported service manager detected; run `cfsmx-agent run` directly"
            );
        }
    }

    println!(
        "Installed {} ({}) — config: {}, spool: {}",
        paths.service_name,
        manager.as_str(),
        paths.config_file.display(),
        paths.spool_dir.display()
    );
    Ok(())
}

/// Stops and removes an installed service instance.
pub fn uninstall_service(args: &UninstallArgs) -> Result<()> {
    let paths = InstancePaths::resolve(&args.instance)?;
    let manager = detect_service_manager(&paths);
    match manager {
        ServiceManager::Systemd => {
            let unit = format!("{}.service", paths.service_name);
            let _ = Command::new("systemctl").args(["stop", &unit]).status();
            let _ = Command::new("systemctl").args(["disable", &unit]).status();
            let _ = fs::remove_file(&paths.systemd_unit_file);
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        }
        ServiceManager::SystemdUser => {
            let unit = format!("{}.service", paths.service_name);
            let _ = Command::new("systemctl")
                .args(["--user", "stop", &unit])
                .status();
            let _ = Command::new("systemctl")
                .args(["--user", "disable", &unit])
                .status();
            let _ = fs::remove_file(&paths.systemd_unit_file);
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
        }
        ServiceManager::OpenRc => {
            let _ = Command::new("rc-service")
                .args([&paths.service_name, "stop"])
                .status();
            let _ = Command::new("rc-update")
                .args(["del", &paths.service_name, "default"])
                .status();
            let _ = fs::remove_file(&paths.openrc_script_file);
        }
        ServiceManager::Launchd => {
            let domain = launchd_domain(&paths);
            let plist = paths.launchd_plist_file.to_string_lossy().into_owned();
            let _ = Command::new("launchctl")
                .args(["bootout", &domain, &plist])
                .status();
            let _ = fs::remove_file(&paths.launchd_plist_file);
        }
        ServiceManager::WindowsScm => {
            let _ = Command::new("sc.exe")
                .args(["stop", &paths.service_name])
                .status();
            let _ = Command::new("sc.exe")
                .args(["delete", &paths.service_name])
                .status();
        }
        ServiceManager::ForegroundOnly => {}
    }

    let _ = fs::remove_file(&paths.binary_file);
    if args.purge {
        let _ = fs::remove_dir_all(&paths.config_dir);
        let _ = fs::remove_dir_all(&paths.spool_dir);
    }
    println!("Uninstalled {} (purge={})", paths.service_name, args.purge);
    Ok(())
}

/// Checks live service status string (`active`, `inactive`, `not-installed`, etc.).
#[must_use]
pub fn query_service_status(paths: &InstancePaths) -> String {
    match detect_service_manager(paths) {
        ServiceManager::Systemd => {
            let unit = format!("{}.service", paths.service_name);
            command_stdout("systemctl", &["is-active", &unit])
                .unwrap_or_else(|| "inactive".to_owned())
        }
        ServiceManager::SystemdUser => {
            let unit = format!("{}.service", paths.service_name);
            command_stdout("systemctl", &["--user", "is-active", &unit])
                .unwrap_or_else(|| "inactive".to_owned())
        }
        ServiceManager::OpenRc => command_stdout("rc-service", &[&paths.service_name, "status"])
            .unwrap_or_else(|| "stopped".to_owned()),
        ServiceManager::Launchd => {
            let target = format!("{}/{}", launchd_domain(paths), paths.launchd_label);
            if Command::new("launchctl")
                .args(["print", &target])
                .output()
                .is_ok_and(|o| o.status.success())
            {
                "active".to_owned()
            } else {
                "inactive".to_owned()
            }
        }
        ServiceManager::WindowsScm => {
            let out = command_stdout("sc.exe", &["query", &paths.service_name]).unwrap_or_default();
            if out.contains("RUNNING") {
                "active".to_owned()
            } else if out.contains("STOPPED") {
                "stopped".to_owned()
            } else {
                "not-installed".to_owned()
            }
        }
        ServiceManager::ForegroundOnly => "foreground".to_owned(),
    }
}

/// Applies explicit CLI connection overrides onto an [`AgentConfig`].
pub fn apply_cli_overrides(
    cfg: &mut AgentConfig,
    flags: &crate::cli::ConnectionFlags,
) -> Result<()> {
    if let Some(id) = &flags.id {
        id.trim().clone_into(&mut cfg.server_id);
    }
    if let Some(secret) = &flags.secret {
        secret.trim().clone_into(&mut cfg.secret);
    }
    if let Some(url) = &flags.url {
        url.trim().clone_into(&mut cfg.worker_url);
    }
    if let Some(name) = &flags.name {
        name.trim().clone_into(&mut cfg.name);
    }
    if let Some(ua) = &flags.ua {
        cfg.ua = cfsmx_protocol::normalize_user_agent(ua);
    }
    if let Some(auto) = &flags.auto_update {
        if let Some(parsed) = crate::cli::parse_bool_flag(auto) {
            cfg.auto_update = parsed;
        }
    }
    if let Some(src) = &flags.ping_source {
        let trimmed = src.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::IpAddr>().is_err() {
            bail!("invalid -ping_source IP address: '{trimmed}'");
        }
        trimmed.clone_into(&mut cfg.ping_source);
    }
    if let Some(iface) = &flags.interface {
        cfg.interface = cfsmx_protocol::normalize_interface_list(iface)?;
    }
    if let Some(mirror) = &flags.mirror {
        mirror.trim().clone_into(&mut cfg.update_proxy);
    }
    if let Some(channel) = flags.channel {
        channel.as_str().clone_into(&mut cfg.release_channel);
    }
    if let Some(bf) = &flags.backfill_url {
        bf.trim().clone_into(&mut cfg.backfill_url);
    }
    Ok(())
}

fn install_windows_scm_service(paths: &InstancePaths) -> Result<()> {
    let _ = Command::new("sc.exe")
        .args(["stop", &paths.service_name])
        .status();
    let _ = Command::new("sc.exe")
        .args(["delete", &paths.service_name])
        .status();

    let instance_arg = if paths.instance.is_empty() {
        String::new()
    } else {
        format!(" --instance={}", paths.instance)
    };
    let bin_path = format!(
        "\"{}\" run --windows-service{} --config=\"{}\"",
        paths.binary_file.display(),
        instance_arg,
        paths.config_file.display()
    );
    let bin_arg = format!("binPath= {bin_path}");
    run_checked(
        "sc.exe",
        &[
            "create",
            &paths.service_name,
            &bin_arg,
            "start=",
            "auto",
            "DisplayName=",
            &format!("CFSMX Probe Agent ({})", paths.service_name),
        ],
    )?;
    run_checked("sc.exe", &["start", &paths.service_name])?;
    Ok(())
}

fn launchd_domain(paths: &InstancePaths) -> String {
    if paths.user_mode {
        let uid = command_stdout("id", &["-u"]).unwrap_or_else(|| "501".to_owned());
        format!("gui/{uid}")
    } else {
        "system".to_owned()
    }
}

fn write_text(path: &Path, content: &str, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn run_checked(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program} {}`", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`{program} {}` failed ({}): {}",
            args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}
