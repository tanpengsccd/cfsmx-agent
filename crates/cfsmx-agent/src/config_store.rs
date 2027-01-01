//! Atomic `KEY="VALUE"` configuration persistence compatible with legacy `cf-probe` `config.conf`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use cfsmx_protocol::{
    normalize_interface_list, normalize_ping_node, normalize_ping_timeout_ms, normalize_user_agent,
    AgentConfig, ConnectionMode, DynamicConfigPatch, PingMode, AGENT_CONFIG_SCHEMA_VERSION,
    MAX_PING_TIMEOUT_MS, MIN_PING_TIMEOUT_MS,
};

/// Parses a shell-style `KEY="VALUE"` configuration file into a map.
pub fn parse_kv_file(path: &Path) -> Result<HashMap<String, String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    Ok(parse_kv_str(&content))
}

/// Parses `KEY="VALUE"` lines from string content.
#[must_use]
pub fn parse_kv_str(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_owned();
        let mut val = v.trim();
        if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
            val = &val[1..val.len() - 1];
        }
        map.insert(key, val.replace(r#"\""#, "\""));
    }
    map
}

/// Reads an [`AgentConfig`] from `config.conf` (compatible with both `cfsmx-agent` and `cf-probe`).
pub fn read_config(path: &Path) -> Result<AgentConfig> {
    let values = parse_kv_file(path)?;
    Ok(config_from_kv(&values))
}

/// Constructs an [`AgentConfig`] from parsed key-value entries.
#[must_use]
pub fn config_from_kv<S: std::hash::BuildHasher>(
    values: &HashMap<String, String, S>,
) -> AgentConfig {
    let mut cfg = AgentConfig::default();
    if let Some(v) = values.get("SERVER_ID") {
        cfg.server_id.clone_from(v);
    }
    if let Some(v) = values.get("SECRET") {
        cfg.secret.clone_from(v);
    }
    if let Some(v) = values.get("WORKER_URL") {
        cfg.worker_url.clone_from(v);
    }
    if let Some(v) = values.get("NAME") {
        cfg.name.clone_from(v);
    }
    if let Some(v) = values.get("COLLECT_INTERVAL").and_then(|s| s.parse().ok()) {
        cfg.collect_interval = v;
    }
    if let Some(v) = values.get("REPORT_INTERVAL").and_then(|s| s.parse().ok()) {
        if v >= 1 {
            cfg.report_interval = v;
        }
    }
    if let Some(v) = values
        .get("WSS_REPORT_INTERVAL")
        .and_then(|s| s.parse::<u32>().ok())
    {
        if (1..=5).contains(&v) {
            cfg.wss_report_interval = Some(v);
        }
    }
    if let Some(v) = values.get("RESET_DAY").and_then(|s| s.parse::<u8>().ok()) {
        if v <= 31 {
            cfg.reset_day = v;
        }
    }
    if let Some(v) = values
        .get("CT_NODE")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.custom_ct = v;
    }
    if let Some(v) = values
        .get("CU_NODE")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.custom_cu = v;
    }
    if let Some(v) = values
        .get("CM_NODE")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.custom_cm = v;
    }
    if let Some(v) = values
        .get("BD_NODE")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.custom_bd = v;
    }
    if let Some(v) = values
        .get("NODE_1")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.node_1 = v;
    }
    if let Some(v) = values
        .get("NODE_2")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.node_2 = v;
    }
    if let Some(v) = values
        .get("NODE_3")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.node_3 = v;
    }
    if let Some(v) = values
        .get("NODE_4")
        .and_then(|s| normalize_ping_node(s).ok())
    {
        cfg.node_4 = v;
    }
    if let Some(v) = values
        .get("INTERFACE")
        .and_then(|s| normalize_interface_list(s).ok())
    {
        cfg.interface = v;
    }
    if let Some(v) = values
        .get("CONNECTION_MODE")
        .and_then(|s| ConnectionMode::parse(s).ok())
    {
        cfg.connection_mode = v;
    }
    if let Some(v) = values
        .get("PING_MODE")
        .and_then(|s| PingMode::parse(s).ok())
    {
        cfg.ping_mode = v;
    }
    if let Some(v) = values
        .get("PING_TIMEOUT_MS")
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        if (MIN_PING_TIMEOUT_MS..=MAX_PING_TIMEOUT_MS).contains(&v) {
            cfg.ping_timeout_ms = v;
        }
    }
    if let Some(v) = values.get("PING_SOURCE") {
        v.trim().clone_into(&mut cfg.ping_source);
    }
    if let Some(v) = values.get("UA") {
        cfg.ua = normalize_user_agent(v);
    }
    if let Some(v) = values.get("ACCOUNT_SCOPE") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut cfg.account_scope);
        }
    }
    if let Some(v) = values.get("AUTO_UPDATE") {
        cfg.auto_update = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(v) = values.get("UPDATE_PROXY") {
        v.trim().clone_into(&mut cfg.update_proxy);
    }
    if let Some(v) = values.get("RELEASE_CHANNEL") {
        let ch = v.trim().to_ascii_lowercase();
        if ch == "beta" || ch == "stable" {
            cfg.release_channel = ch;
        }
    }
    cfg.spool_dir = values
        .get("SPOOL_DIR")
        .filter(|v| !v.trim().is_empty())
        .map(Into::into);
    if let Some(v) = values.get("BACKFILL_URL") {
        v.trim().clone_into(&mut cfg.backfill_url);
    }
    if let Some(v) = values.get("CONFIG_MD5") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut cfg.config_md5);
        }
    }
    cfg.schema_version = AGENT_CONFIG_SCHEMA_VERSION;
    cfg
}

/// Applies a validated [`DynamicConfigPatch`] onto an [`AgentConfig`].
pub fn apply_dynamic_patch(cfg: &mut AgentConfig, patch: &DynamicConfigPatch) {
    cfg.collect_interval = patch.collect_interval;
    cfg.report_interval = patch.report_interval;
    cfg.wss_report_interval = patch.wss_report_interval;
    cfg.reset_day = patch.reset_day;
    cfg.schema_version = patch.schema_version;
    cfg.custom_ct.clone_from(&patch.custom_ct);
    cfg.custom_cu.clone_from(&patch.custom_cu);
    cfg.custom_cm.clone_from(&patch.custom_cm);
    cfg.custom_bd.clone_from(&patch.custom_bd);
    cfg.node_1.clone_from(&patch.node_1);
    cfg.node_2.clone_from(&patch.node_2);
    cfg.node_3.clone_from(&patch.node_3);
    cfg.node_4.clone_from(&patch.node_4);
    cfg.interface.clone_from(&patch.interface);
    cfg.connection_mode = patch.connection_mode;
    cfg.ping_mode = patch.ping_mode;
    cfg.ping_timeout_ms = normalize_ping_timeout_ms(patch.ping_timeout_ms);
    cfg.config_md5.clone_from(&patch.computed_md5);
}

/// Atomically writes `config.conf` with restricted permissions (`0600` on Unix).
pub fn write_config(path: &Path, cfg: &AgentConfig) -> Result<()> {
    let mut content = String::with_capacity(512);
    let push_kv = |out: &mut String, k: &str, v: &str| {
        let escaped = v.replace('"', r#"\""#);
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&escaped);
        out.push_str("\"\n");
    };

    push_kv(&mut content, "SERVER_ID", &cfg.server_id);
    push_kv(&mut content, "SECRET", &cfg.secret);
    push_kv(&mut content, "WORKER_URL", &cfg.worker_url);
    push_kv(&mut content, "NAME", &cfg.name);
    push_kv(
        &mut content,
        "COLLECT_INTERVAL",
        &cfg.collect_interval.to_string(),
    );
    push_kv(
        &mut content,
        "REPORT_INTERVAL",
        &cfg.report_interval.to_string(),
    );
    if let Some(wss) = cfg.wss_report_interval {
        push_kv(&mut content, "WSS_REPORT_INTERVAL", &wss.to_string());
    }
    push_kv(&mut content, "CT_NODE", &cfg.custom_ct);
    push_kv(&mut content, "CU_NODE", &cfg.custom_cu);
    push_kv(&mut content, "CM_NODE", &cfg.custom_cm);
    push_kv(&mut content, "BD_NODE", &cfg.custom_bd);
    push_kv(&mut content, "NODE_1", &cfg.node_1);
    push_kv(&mut content, "NODE_2", &cfg.node_2);
    push_kv(&mut content, "NODE_3", &cfg.node_3);
    push_kv(&mut content, "NODE_4", &cfg.node_4);
    push_kv(&mut content, "INTERFACE", &cfg.interface);
    push_kv(&mut content, "RESET_DAY", &cfg.reset_day.to_string());
    push_kv(
        &mut content,
        "CONNECTION_MODE",
        cfg.connection_mode.as_str(),
    );
    push_kv(&mut content, "PING_MODE", cfg.ping_mode.as_str());
    push_kv(
        &mut content,
        "PING_TIMEOUT_MS",
        &normalize_ping_timeout_ms(cfg.ping_timeout_ms).to_string(),
    );
    push_kv(&mut content, "PING_SOURCE", &cfg.ping_source);
    push_kv(&mut content, "UA", &cfg.ua);
    push_kv(&mut content, "ACCOUNT_SCOPE", &cfg.account_scope);
    push_kv(
        &mut content,
        "AUTO_UPDATE",
        if cfg.auto_update { "1" } else { "0" },
    );
    push_kv(&mut content, "UPDATE_PROXY", &cfg.update_proxy);
    push_kv(&mut content, "RELEASE_CHANNEL", &cfg.release_channel);
    push_kv(&mut content, "BACKFILL_URL", &cfg.backfill_url);
    if let Some(dir) = &cfg.spool_dir {
        let value = dir.to_str().context("离线目录必须为 UTF-8 路径")?;
        anyhow::ensure!(
            !value.contains(['\n', '\r']) && !value.trim().is_empty(),
            "无效离线目录"
        );
        push_kv(&mut content, "SPOOL_DIR", value);
    }
    let md5 = if cfg.config_md5.trim().is_empty() {
        "none"
    } else {
        cfg.config_md5.trim()
    };
    push_kv(&mut content, "CONFIG_MD5", md5);

    cfsmx_storage::replace(path, content.as_bytes()).context("无法原子写入探针配置")?;
    Ok(())
}
