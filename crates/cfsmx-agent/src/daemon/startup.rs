//! 镜像入口的环境变量只用于没有配置文件的容器。

use std::ffi::OsString;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use cfsmx_protocol::{is_valid_user_agent, AgentConfig};
use url::Url;

use crate::cli::ConnectionFlags;
use crate::config_store::{config_from_kv, parse_kv_str, read_config, write_config};
use crate::service::apply_cli_overrides;

#[derive(Clone, Copy)]
pub(super) enum ConfigTarget<'a> {
    File(&'a Path),
    Memory,
}

impl ConfigTarget<'_> {
    pub(super) fn save(self, cfg: &AgentConfig) -> Result<()> {
        match self {
            Self::File(path) => write_config(path, cfg),
            Self::Memory => Ok(()),
        }
    }
}

pub(super) fn load<'a>(
    path: &'a Path,
    flags: &ConnectionFlags,
) -> Result<(AgentConfig, ConfigTarget<'a>)> {
    if cfg!(target_os = "linux")
        && path == Path::new("/data/config.conf")
        && Path::new("/.dockerenv").is_file()
    {
        return docker_config(path, flags, |key| std::env::var_os(key));
    }
    let mut cfg = if path.try_exists()? {
        read_config(path)?
    } else {
        AgentConfig::default()
    };
    if !cfg.secret.trim().is_empty() || !cfg.worker_url.trim().is_empty() {
        cfsmx_storage::protect(path)?;
    }
    apply_cli_overrides(&mut cfg, flags)?;
    Ok((cfg, ConfigTarget::File(path)))
}

fn docker_config<'a>(
    path: &'a Path,
    flags: &ConnectionFlags,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<(AgentConfig, ConfigTarget<'a>)> {
    // 卷上只要存在配置就沿用整个文件。不可读、损坏或不完整均不向环境借用凭据。
    let Some(bytes) =
        cfsmx_storage::read(path).context("无法读取挂载配置，请检查文件归属和权限")?
    else {
        let mut cfg = if flags.url.is_some() || flags.secret.is_some() || flags.id.is_some() {
            // 显式 CLI 继续支持无 ID 自动发现，禁止将命令行密钥发往环境指定的地址。
            ensure!(
                flags.url.is_some() && flags.secret.is_some(),
                "空卷使用 CLI 时需同时提供 --url 和 --secret"
            );
            AgentConfig::default()
        } else {
            ensure!(flags.backfill_url.is_none(), "环境身份不能单独覆盖补传地址");
            panel_env(&env)?
        };
        apply_cli_overrides(&mut cfg, flags)?;
        let target = if cfg.server_id.is_empty() {
            ConfigTarget::File(path)
        } else {
            ConfigTarget::Memory
        };
        return Ok((cfg, target));
    };
    if env("WORKER_URL").is_some() {
        tracing::warn!("已挂载配置文件，忽略容器环境中的连接参数");
    }
    let mut cfg = config_from_kv(&parse_kv_str(std::str::from_utf8(&bytes)?));
    let new_destination = flags
        .url
        .as_deref()
        .is_some_and(|v| v.trim() != cfg.worker_url)
        || flags
            .id
            .as_deref()
            .is_some_and(|v| v.trim() != cfg.server_id)
        || flags
            .backfill_url
            .as_deref()
            .is_some_and(|v| v.trim() != cfg.backfill_url);
    if new_destination {
        ensure!(
            flags.url.is_some() && flags.secret.is_some() && flags.id.is_some(),
            "切换挂载配置的目的地需显式提供 --id、--url 和 --secret"
        );
        // 新身份不能继承旧补传地址、配置摘要、采集设置或私有离线目录。
        cfg = AgentConfig::default();
    }
    let target = if new_destination || flags.secret.is_some() || flags.ua.is_some() {
        ConfigTarget::Memory
    } else {
        ConfigTarget::File(path)
    };
    apply_cli_overrides(&mut cfg, flags)?;
    Ok((cfg, target))
}

fn panel_env(env: &impl Fn(&str) -> Option<OsString>) -> Result<AgentConfig> {
    let required = |name: &str| -> Result<String> {
        let raw = env(name)
            .and_then(|v| v.into_string().ok())
            .with_context(|| format!("缺少或无法解析 {name}"))?;
        ensure!(
            !raw.trim().is_empty() && raw == raw.trim() && !raw.contains(char::is_control),
            "{name} 不能为空或包含控制字符及首尾空白"
        );
        Ok(raw)
    };
    let server_id = required("SERVER_ID")?;
    ensure!(
        server_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')),
        "无效 SERVER_ID"
    );
    let secret = required("SECRET")?;
    ensure!(http::HeaderValue::from_str(&secret).is_ok(), "无效 SECRET");
    let worker_url = required("WORKER_URL")?;
    let url = Url::parse(&worker_url).context("无效 WORKER_URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && worker_url.split_once("://").is_some_and(|(scheme, rest)| {
                scheme.eq_ignore_ascii_case(url.scheme()) && !rest.starts_with('/')
            })
            && !worker_url.contains(['\\', ' '])
            && url.host_str().is_some()
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none(),
        "WORKER_URL 须为不含凭据、查询和片段的 HTTP(S) 地址"
    );
    let mut cfg = AgentConfig {
        server_id,
        secret,
        worker_url,
        ..AgentConfig::default()
    };
    if let Some(ua) = env("UA") {
        let ua = ua.into_string().ok().context("无法解析 UA")?;
        ensure!(ua.trim() == ua && is_valid_user_agent(&ua), "无效 UA");
        cfg.ua = ua;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::Destination;
    use std::fs;

    fn panel(key: &str) -> Option<OsString> {
        Some(match key {
            "SERVER_ID" => "demo".into(),
            "SECRET" => "demo_token_placeholder".into(),
            "WORKER_URL" => "https://example.com/u/demo".into(),
            "UA" => "demo/1.0".into(),
            _ => return None,
        })
    }

    #[test]
    fn empty_volume_uses_a_complete_ephemeral_identity() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("config.conf");
        let flags = ConnectionFlags::default();
        let (mut cfg, target) = docker_config(&path, &flags, panel)?;
        assert_eq!(cfg.server_id, "demo");
        assert_eq!(cfg.worker_url, "https://example.com/u/demo");
        assert_eq!(cfg.ua, "demo/1.0");
        assert_eq!(cfg.secret, "demo_token_placeholder");
        let owner = Destination::from_config(&cfg).unwrap();
        cfg.report_interval = 5;
        target.save(&cfg)?;
        super::super::maybe_update_ua(&mut cfg, target, "demo/2.0");
        assert_eq!(cfg.ua, "demo/2.0");
        assert!(!path.try_exists()?);
        let (next, _) = docker_config(&path, &flags, |key| match key {
            "UA" => None,
            "SECRET" => Some("demo_token_placeholder_2".into()),
            _ => panel(key),
        })?;
        assert_eq!(next.ua, AgentConfig::default().ua);
        assert_eq!(Destination::from_config(&next), Some(owner.clone()));
        let (other, _) = docker_config(&path, &flags, |key| match key {
            "WORKER_URL" => Some("https://example.com/update".into()),
            _ => panel(key),
        })?;
        assert_ne!(Destination::from_config(&other), Some(owner));
        Ok(())
    }

    #[test]
    fn invalid_or_partial_environment_cannot_start_or_expose_values() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("config.conf");
        for (name, invalid) in [
            ("SERVER_ID", None),
            ("WORKER_URL", None),
            ("SECRET", None),
            ("SERVER_ID", Some(" ")),
            ("SERVER_ID", Some("a/b")),
            ("SECRET", Some("demo_token_placeholder\n")),
            (
                "WORKER_URL",
                Some("https://demo_token_placeholder:@example.com/update"),
            ),
            ("WORKER_URL", Some("ftp://example.com/update")),
            ("WORKER_URL", Some("http:///update")),
            (
                "WORKER_URL",
                Some("https://example.com/update?key=demo_token_placeholder"),
            ),
            ("UA", Some("demo\r\n")),
            ("UA", Some(" ")),
        ] {
            let result = docker_config(&path, &ConnectionFlags::default(), |key| {
                if key == name {
                    invalid.map(Into::into)
                } else {
                    panel(key)
                }
            });
            let Err(err) = result else {
                panic!("未阻断无效 {name}")
            };
            assert!(!format!("{err:#}").contains("demo_token_placeholder"));
        }
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn mounted_file_and_cli_never_mix_identities() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("config.conf");
        let change_url = ConnectionFlags {
            url: Some("https://example.com/update".into()),
            ..Default::default()
        };
        assert!(docker_config(&path, &change_url, panel).is_err());
        let original = concat!(
            "SERVER_ID=old\nWORKER_URL=https://example.com/u/old\n",
            "SECRET=demo_token_placeholder_old\nUA=old\n",
            "BACKFILL_URL=https://example.com/old\nCONFIG_MD5=old\n",
        );
        fs::write(&path, original)?;
        let (file, _) = docker_config(&path, &ConnectionFlags::default(), panel)?;
        assert_eq!(file.server_id, "old");
        assert_eq!(file.secret, "demo_token_placeholder_old");
        assert_eq!(file.ua, "old");
        assert!(docker_config(&path, &change_url, panel).is_err());
        let flags = ConnectionFlags {
            id: Some("new".into()),
            secret: Some("demo_token_placeholder".into()),
            ua: Some("cli".into()),
            ..change_url
        };
        let (cli, target) = docker_config(&path, &flags, panel)?;
        assert_eq!(cli.server_id, "new");
        assert_eq!(cli.secret, "demo_token_placeholder");
        assert_eq!(cli.ua, "cli");
        assert_eq!(cli.backfill_url, "");
        assert_ne!(cli.config_md5, "old");
        target.save(&cli)?;
        assert_eq!(fs::read_to_string(&path)?, original);
        fs::write(&path, "SERVER_ID=old\n")?;
        let (partial, _) = docker_config(&path, &ConnectionFlags::default(), panel)?;
        assert!(partial.secret.is_empty() && partial.worker_url.is_empty());
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(docker_config(&path, &ConnectionFlags::default(), panel).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn broken_mount_link_never_falls_back_to_environment() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("config.conf");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &path)?;
        assert!(docker_config(&path, &ConnectionFlags::default(), panel).is_err());
        Ok(())
    }
}
