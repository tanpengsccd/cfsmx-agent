//! Cross-platform filesystem and service paths supporting multi-instance coexistence.

use std::path::{Path, PathBuf};

/// Resolved paths and service identifiers for a single agent instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstancePaths {
    /// Empty for default instance; lowercase slug for named instance.
    pub instance: String,
    /// Service name (`cfsmx-agent` or `cfsmx-agent-<slug>`).
    pub service_name: String,
    /// Installed executable path.
    pub binary_file: PathBuf,
    /// Configuration directory.
    pub config_dir: PathBuf,
    /// `config.conf` file path.
    pub config_file: PathBuf,
    /// Monthly traffic ledger path (`traffic.json`).
    pub traffic_file: PathBuf,
    /// Offline spool root directory.
    pub spool_dir: PathBuf,
    /// Log file path (for launchd/openrc/background).
    pub log_file: PathBuf,
    /// Systemd unit file path (Linux).
    pub systemd_unit_file: PathBuf,
    /// `OpenRC` init script path (Alpine/Linux).
    pub openrc_script_file: PathBuf,
    /// Launchd plist path (macOS).
    pub launchd_plist_file: PathBuf,
    /// Launchd label (`com.cfsmx.agent` or `com.cfsmx.agent.<slug>`).
    pub launchd_label: String,
    /// True when installed in unprivileged user scope.
    pub user_mode: bool,
}

/// Sanitizes an optional instance slug to safe lowercase ASCII (`[a-z0-9_-]`).
pub fn sanitize_instance_slug(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        anyhow::bail!(
            "invalid instance slug '{raw}': only lowercase letters, digits, '-' and '_' (max 32 chars)"
        );
    }
    Ok(trimmed)
}

impl InstancePaths {
    /// Resolves platform paths for an instance slug (empty = default instance).
    pub fn resolve(instance: &str) -> anyhow::Result<Self> {
        let slug = sanitize_instance_slug(instance)?;
        let service_name = if slug.is_empty() {
            "cfsmx-agent".to_owned()
        } else {
            format!("cfsmx-agent-{slug}")
        };
        let launchd_label = if slug.is_empty() {
            "com.cfsmx.agent".to_owned()
        } else {
            format!("com.cfsmx.agent.{slug}")
        };

        #[cfg(target_os = "windows")]
        {
            let program_data =
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
            let program_files =
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
            let config_dir = PathBuf::from(program_data).join(&service_name);
            let binary_file = PathBuf::from(program_files)
                .join("cfsmx-agent")
                .join(format!("{service_name}.exe"));
            Ok(Self {
                instance: slug,
                config_file: config_dir.join("config.conf"),
                traffic_file: config_dir.join("traffic.json"),
                spool_dir: config_dir.join("spool"),
                log_file: config_dir.join(format!("{service_name}.log")),
                systemd_unit_file: PathBuf::new(),
                openrc_script_file: PathBuf::new(),
                launchd_plist_file: PathBuf::new(),
                launchd_label,
                service_name,
                binary_file,
                config_dir,
                user_mode: false,
            })
        }

        #[cfg(not(target_os = "windows"))]
        {
            let is_root = is_root_unix();
            if is_root {
                let binary_file = PathBuf::from("/usr/local/bin").join(&service_name);
                #[cfg(target_os = "macos")]
                let config_dir = PathBuf::from("/usr/local/etc").join(&service_name);
                #[cfg(not(target_os = "macos"))]
                let config_dir = PathBuf::from("/etc").join(&service_name);

                #[cfg(target_os = "macos")]
                let spool_dir = PathBuf::from("/usr/local/var/lib")
                    .join(&service_name)
                    .join("spool");
                #[cfg(not(target_os = "macos"))]
                let spool_dir = PathBuf::from("/var/lib").join(&service_name).join("spool");

                let spool_dir = select_existing_spool(spool_dir, &config_dir);
                let log_file = PathBuf::from("/var/log").join(format!("{service_name}.log"));
                let systemd_unit_file =
                    PathBuf::from("/etc/systemd/system").join(format!("{service_name}.service"));
                let openrc_script_file = PathBuf::from("/etc/init.d").join(&service_name);
                let launchd_plist_file =
                    PathBuf::from("/Library/LaunchDaemons").join(format!("{launchd_label}.plist"));

                Ok(Self {
                    instance: slug,
                    config_file: config_dir.join("config.conf"),
                    traffic_file: config_dir.join("traffic.json"),
                    spool_dir,
                    log_file,
                    systemd_unit_file,
                    openrc_script_file,
                    launchd_plist_file,
                    launchd_label,
                    service_name,
                    binary_file,
                    config_dir,
                    user_mode: false,
                })
            } else {
                let home =
                    std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
                let config_dir = home.join(format!(".{service_name}"));
                let binary_file = home.join(".local/bin").join(&service_name);
                let systemd_unit_file = home
                    .join(".config/systemd/user")
                    .join(format!("{service_name}.service"));
                let launchd_plist_file = home
                    .join("Library/LaunchAgents")
                    .join(format!("{launchd_label}.plist"));
                Ok(Self {
                    instance: slug,
                    config_file: config_dir.join("config.conf"),
                    traffic_file: config_dir.join("traffic.json"),
                    spool_dir: config_dir.join("spool"),
                    log_file: config_dir.join(format!("{service_name}.log")),
                    systemd_unit_file,
                    openrc_script_file: PathBuf::new(),
                    launchd_plist_file,
                    launchd_label,
                    service_name,
                    binary_file,
                    config_dir,
                    user_mode: true,
                })
            }
        }
    }

    /// 诊断、导出和状态查询使用同一优先级。单独指定目录可直接查看未绑定的旧文件。
    pub fn for_command(
        instance: &str,
        config: Option<&Path>,
        spool: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let mut paths = Self::resolve(instance)?;
        if let Some(config) = config {
            paths = paths.with_config_override(config);
        }
        if let Some(dir) = spool {
            paths.set_cli_spool_dir(dir)?;
        }
        if (config.is_some() || spool.is_none()) && paths.config_file.try_exists()? {
            let cfg = crate::config_store::read_config(&paths.config_file)?;
            if let (None, Some(dir)) = (spool, &cfg.spool_dir) {
                paths.set_spool_dir(dir)?;
            }
            if let Some(dest) = crate::destination::Destination::from_config(&cfg) {
                paths.spool_dir = dest.spool_dir(&paths.spool_dir);
                paths.traffic_file = dest.traffic_file(&paths.traffic_file);
            }
        }
        Ok(paths)
    }

    /// 命令行相对路径沿用 export 的工作目录语义。安装服务时保存绝对路径。
    pub fn set_cli_spool_dir(&mut self, dir: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(!dir.as_os_str().is_empty(), "离线目录不能为空");
        self.spool_dir = std::path::absolute(dir)?;
        Ok(())
    }

    /// 相对路径相对于配置目录，服务管理器切换工作目录不会改变含义。
    pub fn set_spool_dir(&mut self, dir: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(!dir.as_os_str().is_empty(), "离线目录不能为空");
        self.spool_dir = self.config_dir.join(dir);
        Ok(())
    }

    /// Overrides the config file (and derives sibling `traffic.json` and `spool/` when needed).
    #[must_use]
    pub fn with_config_override(mut self, config_path: &Path) -> Self {
        if config_path == self.config_file {
            return self;
        }
        self.config_file = config_path.to_path_buf();
        if let Some(parent) = config_path.parent() {
            self.config_dir = parent.to_path_buf();
            self.traffic_file = parent.join("traffic.json");
            self.spool_dir = parent.join("spool");
        }
        self
    }
}

// 旧服务显式传入默认配置时写到了配置旁的 spool。沿用非空旧目录，不移动文件或合并游标。
#[cfg(any(not(windows), test))]
fn select_existing_spool(default: PathBuf, config_dir: &Path) -> PathBuf {
    let legacy = config_dir.join("spool");
    let populated = |path: &Path| {
        path.join("cursor.json").is_file()
            || std::fs::read_dir(path).is_ok_and(|entries| {
                entries.flatten().any(|e| {
                    e.file_name().to_str().is_some_and(|s| {
                        cfsmx_spool::store::is_shard_name(s) || cfsmx_spool::store::is_partition(s)
                    })
                })
            })
    };
    if legacy != default && populated(&legacy) {
        if populated(&default) {
            tracing::warn!("两个离线目录均有数据，沿用旧服务目录。可用 --spool-dir 指定另一目录");
        }
        legacy
    } else {
        default
    }
}

#[cfg(not(target_os = "windows"))]
fn is_root_unix() -> bool {
    std::env::var("EUID").is_ok_and(|v| v == "0")
        || std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

/// Returns standard candidate parent directories where legacy `cf-probe*` installs reside.
#[must_use]
pub fn default_legacy_cf_probe_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(target_os = "windows")]
    {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
        roots.push(PathBuf::from(program_data));
    }
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/usr/local/etc"));
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home));
        }
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        roots.push(PathBuf::from("/etc/config"));
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home));
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_state_keeps_precedence_without_moving_files() -> std::io::Result<()> {
        let d = tempfile::tempdir()?;
        let canonical = d.path().join("state");
        let config = d.path().join("etc");
        let old = config.join("spool");
        std::fs::create_dir_all(&old)?;
        std::fs::create_dir_all(&canonical)?;
        std::fs::write(old.join("notes"), "unrelated")?;
        assert_eq!(select_existing_spool(canonical.clone(), &config), canonical);
        std::fs::write(old.join("2026-12-01.jsonl.gz"), "data")?;
        assert_eq!(select_existing_spool(canonical.clone(), &config), old);
        std::fs::write(canonical.join("cursor.json"), "other")?;
        assert_eq!(select_existing_spool(canonical.clone(), &config), old);
        assert_eq!(
            std::fs::read_to_string(canonical.join("cursor.json"))?,
            "other"
        );
        Ok(())
    }
}
