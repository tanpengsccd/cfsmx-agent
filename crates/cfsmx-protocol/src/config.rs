//! Schema v8 agent configuration, validation, serialization, and `ConfigMD5` hashing.

use std::fmt::{self, Write as _};
use std::net::IpAddr;

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Current agent configuration schema version aligned with CFSMX `AGENT_CONFIG_SCHEMA_VERSION`.
pub const AGENT_CONFIG_SCHEMA_VERSION: u8 = 8;
/// Default per-probe latency timeout in milliseconds (`3000ms`).
pub const DEFAULT_PING_TIMEOUT_MS: u32 = 3_000;
/// Minimum allowed per-probe latency timeout in milliseconds (`1000ms`).
pub const MIN_PING_TIMEOUT_MS: u32 = 1_000;
/// Maximum allowed per-probe latency timeout in milliseconds (`10000ms`).
pub const MAX_PING_TIMEOUT_MS: u32 = 10_000;
/// Default HTTP report interval in seconds.
pub const DEFAULT_REPORT_INTERVAL_SEC: u32 = 60;
/// Default WSS report interval in seconds.
pub const DEFAULT_WSS_REPORT_INTERVAL_SEC: u32 = 2;
/// Default User-Agent aligned with CFSMX WAF whitelist (`DEFAULT_USER_AGENT`).
pub const DEFAULT_USER_AGENT: &str = "cfsm";
/// Maximum allowed custom User-Agent length.
pub const MAX_USER_AGENT_LENGTH: usize = 100;
/// Maximum allowed traffic correction in GiB.
pub const MAX_TRAFFIC_CORRECTION_GB: f64 = 1_000_000.0;

/// HTTP/WSS header carrying config schema version.
pub const AGENT_CONFIG_SCHEMA_HEADER: &str = "X-Agent-Config-Schema";
/// HTTP/WSS header carrying config MD5 digest.
pub const AGENT_CONFIG_MD5_HEADER: &str = "X-Agent-Config-Md5";
/// HTTP header carrying agent version string.
pub const AGENT_VERSION_HEADER: &str = "X-Agent-Version";
/// HTTP response header carrying server-managed custom User-Agent.
pub const AGENT_UA_HEADER: &str = "X-Ua";
/// WSS handshake & backfill auth header carrying panel API secret.
pub const AGENT_SECRET_HEADER: &str = "X-CFSM-Secret";
/// Auto-discovery status response header (`created`, `reused`, `failed[:code]`).
pub const AGENT_AUTO_DISCOVERY_HEADER: &str = "X-CFSM-Auto-Discovery";
/// Auto-discovery assigned server ID response header.
pub const AGENT_AUTO_DISCOVERY_SERVER_ID_HEADER: &str = "X-CFSM-Server-Id";
/// Header reporting server WSS schedule mode (`active`, `inactive`, `disabled`).
pub const AGENT_WSS_MODE_HEADER: &str = "X-Agent-Wss-Mode";
/// Header reporting server WSS schedule reason.
pub const AGENT_WSS_REASON_HEADER: &str = "X-Agent-Wss-Reason";
/// Header reporting fallback reason on HTTP requests.
pub const AGENT_FALLBACK_REASON_HEADER: &str = "X-Agent-Fallback-Reason";

const ALLOWED_UA_CHARS: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.-/,:;()+=@#*?~";

/// Errors produced while validating or parsing CFSMX protocol payloads.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// Field failed validation.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Human-readable reason.
        reason: String,
    },
    /// Remote config payload did not match expected MD5.
    #[error("config md5 mismatch: expected {expected}, actual {actual}")]
    ConfigMd5Mismatch {
        /// Expected hex MD5 from response header.
        expected: String,
        /// Computed hex MD5 of parsed config.
        actual: String,
    },
    /// Worker URL could not be parsed or had an unsupported scheme.
    #[error("invalid worker url: {0}")]
    InvalidUrl(String),
}

/// Transport mode configured for reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMode {
    /// Prefer WSS when active and automatically fall back to HTTP POST.
    #[default]
    Auto,
    /// Force HTTP POST reporting only.
    Http,
}

impl ConnectionMode {
    /// Returns the wire string representation used by CFSMX.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http => "http",
        }
    }

    /// Parses a connection mode value (accepting upstream aliases `wss`/`websocket`/`post`).
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "wss" | "websocket" => Ok(Self::Auto),
            "http" | "post" => Ok(Self::Http),
            other => Err(ProtocolError::InvalidField {
                field: "connection_mode",
                reason: format!("unsupported mode '{other}'"),
            }),
        }
    }
}

impl fmt::Display for ConnectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Latency probe protocol mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PingMode {
    /// TCP connect RTT probe (default, works without root).
    #[default]
    Tcp,
    /// ICMP echo probe (falls back or reports permission error if unprivileged).
    Icmp,
}

impl PingMode {
    /// Returns the wire string representation used by CFSMX.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Icmp => "icmp",
        }
    }

    /// Parses a ping mode string.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" => Ok(Self::Tcp),
            "icmp" => Ok(Self::Icmp),
            other => Err(ProtocolError::InvalidField {
                field: "ping_mode",
                reason: format!("unsupported ping mode '{other}'"),
            }),
        }
    }
}

impl fmt::Display for PingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One-shot monthly traffic correction dispatched by CFSMX (in GiB).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TrafficCorrection {
    /// Corrected received monthly traffic in GiB.
    pub rx_correction: f64,
    /// Corrected transmitted monthly traffic in GiB.
    pub tx_correction: f64,
}

/// Clamps a probe timeout value in milliseconds to `[MIN_PING_TIMEOUT_MS, MAX_PING_TIMEOUT_MS]`.
#[must_use]
pub const fn normalize_ping_timeout_ms(raw: u32) -> u32 {
    if raw < MIN_PING_TIMEOUT_MS {
        MIN_PING_TIMEOUT_MS
    } else if raw > MAX_PING_TIMEOUT_MS {
        MAX_PING_TIMEOUT_MS
    } else {
        raw
    }
}

const fn default_ping_timeout_ms() -> u32 {
    DEFAULT_PING_TIMEOUT_MS
}

/// Schema v8 agent configuration (redacts `secret` in `Debug` output).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Assigned server UUID; empty string triggers panel auto-discovery.
    pub server_id: String,
    /// Panel API secret (redacted in `Debug`).
    pub secret: String,
    /// Full HTTP(S) report endpoint URL (e.g. `https://example.com/update` or `/u/<custom>`).
    pub worker_url: String,
    /// Optional explicit server name used only during auto-discovery.
    pub name: String,
    /// Metric collection interval in seconds (`0` disables sub-interval batching).
    pub collect_interval: u32,
    /// HTTP report interval in seconds (`30`, `60`, `120`, `180`).
    pub report_interval: u32,
    /// Optional WSS push interval in seconds (`1..=5`), present when server enables WSS.
    pub wss_report_interval: Option<u32>,
    /// Monthly traffic reset day (`0` = never reset, `1..=31` = day of month).
    pub reset_day: u8,
    /// Schema version (7).
    pub schema_version: u8,
    /// China Telecom probe target (`host` or `host:port`, empty = disabled).
    pub custom_ct: String,
    /// China Unicom probe target.
    pub custom_cu: String,
    /// China Mobile probe target.
    pub custom_cm: String,
    /// Baidu / 4th default probe target.
    pub custom_bd: String,
    /// Extra probe node 1 (Schema v7).
    pub node_1: String,
    /// Extra probe node 2 (Schema v7).
    pub node_2: String,
    /// Extra probe node 3 (Schema v7).
    pub node_3: String,
    /// Extra probe node 4 (Schema v7).
    pub node_4: String,
    /// Comma-separated interface filter (empty = auto-select non-virtual NICs).
    pub interface: String,
    /// Transport preference (`auto` or `http`).
    pub connection_mode: ConnectionMode,
    /// Latency probe mode (`tcp` or `icmp`).
    pub ping_mode: PingMode,
    /// Per-probe latency timeout in milliseconds (`1000..=10000`, Schema v8).
    #[serde(default = "default_ping_timeout_ms")]
    pub ping_timeout_ms: u32,
    /// Local source IP binding for latency probes (excluded from `ConfigMD5`).
    pub ping_source: String,
    /// HTTP/WSS User-Agent (excluded from `ConfigMD5`; synced via `X-Ua`).
    pub ua: String,
    /// Resource scope (`off`, `auto`, `on`; excluded from `ConfigMD5`).
    pub account_scope: String,
    /// Whether automatic self-update is enabled.
    pub auto_update: bool,
    /// Explicit release mirror / proxy base URL (excluded from `ConfigMD5`).
    pub update_proxy: String,
    /// Release channel (`stable` or `beta`, excluded from `ConfigMD5`).
    pub release_channel: String,
    /// Optional explicit backfill endpoint URL (excluded from `ConfigMD5`).
    pub backfill_url: String,
    /// 仅本地配置使用，不参与 Schema v7 或配置摘要。
    #[serde(skip)]
    pub spool_dir: Option<std::path::PathBuf>,
    /// Last applied server config MD5 (`"none"` before first sync).
    pub config_md5: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_id: String::new(),
            secret: String::new(),
            worker_url: String::new(),
            name: String::new(),
            collect_interval: 0,
            report_interval: DEFAULT_REPORT_INTERVAL_SEC,
            wss_report_interval: None,
            reset_day: 1,
            schema_version: AGENT_CONFIG_SCHEMA_VERSION,
            custom_ct: String::new(),
            custom_cu: String::new(),
            custom_cm: String::new(),
            custom_bd: String::new(),
            node_1: String::new(),
            node_2: String::new(),
            node_3: String::new(),
            node_4: String::new(),
            interface: String::new(),
            connection_mode: ConnectionMode::Auto,
            ping_mode: PingMode::Tcp,
            ping_timeout_ms: DEFAULT_PING_TIMEOUT_MS,
            ping_source: String::new(),
            ua: DEFAULT_USER_AGENT.to_owned(),
            account_scope: "off".to_owned(),
            auto_update: false,
            update_proxy: String::new(),
            release_channel: "stable".to_owned(),
            backfill_url: String::new(),
            spool_dir: None,
            config_md5: "none".to_owned(),
        }
    }
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("server_id", &self.server_id)
            .field("secret", &sanitize_secret_redacted(&self.secret))
            .field("worker_url", &self.worker_url)
            .field("name", &self.name)
            .field("collect_interval", &self.collect_interval)
            .field("report_interval", &self.report_interval)
            .field("wss_report_interval", &self.wss_report_interval)
            .field("reset_day", &self.reset_day)
            .field("schema_version", &self.schema_version)
            .field("custom_ct", &self.custom_ct)
            .field("custom_cu", &self.custom_cu)
            .field("custom_cm", &self.custom_cm)
            .field("custom_bd", &self.custom_bd)
            .field("node_1", &self.node_1)
            .field("node_2", &self.node_2)
            .field("node_3", &self.node_3)
            .field("node_4", &self.node_4)
            .field("interface", &self.interface)
            .field("connection_mode", &self.connection_mode)
            .field("ping_mode", &self.ping_mode)
            .field("ping_timeout_ms", &self.ping_timeout_ms)
            .field("ping_source", &self.ping_source)
            .field("ua", &self.ua)
            .field("account_scope", &self.account_scope)
            .field("auto_update", &self.auto_update)
            .field("update_proxy", &self.update_proxy)
            .field("release_channel", &self.release_channel)
            .field("spool_dir", &self.spool_dir.is_some())
            .field("backfill_url", &self.backfill_url)
            .field("config_md5", &self.config_md5)
            .finish()
    }
}

/// Returns a redacted representation of a secret string for logs and `Debug` output.
#[must_use]
pub fn sanitize_secret_redacted(secret: &str) -> &'static str {
    if secret.is_empty() {
        "<empty>"
    } else {
        "<redacted>"
    }
}

/// Serializes the MD5-covered subset of [`AgentConfig`] identically to CFSMX `serializeAgentConfig`.
#[must_use]
pub fn serialize_agent_config(config: &AgentConfig) -> String {
    let version = if (3..=AGENT_CONFIG_SCHEMA_VERSION).contains(&config.schema_version) {
        config.schema_version
    } else {
        AGENT_CONFIG_SCHEMA_VERSION
    };
    let mut out = format!(
        "collect_interval={}&report_interval={}&reset_day={}&schema_version={}&custom_ct={}&custom_cu={}&custom_cm={}&custom_bd={}&interface={}",
        config.collect_interval,
        config.report_interval,
        config.reset_day,
        version,
        config.custom_ct,
        config.custom_cu,
        config.custom_cm,
        config.custom_bd,
        config.interface,
    );
    if version >= 7 {
        let _ = write!(
            out,
            "&node_1={}&node_2={}&node_3={}&node_4={}",
            config.node_1, config.node_2, config.node_3, config.node_4
        );
    }
    if version >= 4 {
        let _ = write!(out, "&connection_mode={}", config.connection_mode.as_str());
    }
    if version >= 5 {
        if let Some(wss_interval) = config.wss_report_interval {
            let _ = write!(out, "&wss_report_interval={wss_interval}");
        }
    }
    if version >= 6 {
        let _ = write!(out, "&ping_mode={}", config.ping_mode.as_str());
    }
    if version >= 8 {
        let _ = write!(
            out,
            "&ping_timeout_ms={}",
            normalize_ping_timeout_ms(config.ping_timeout_ms)
        );
    }
    out
}

/// Computes the exact lowercase 32-char hex MD5 matching CFSMX `describeAgentConfig`.
#[must_use]
pub fn compute_config_md5(config: &AgentConfig) -> String {
    let serialized = serialize_agent_config(config);
    let mut hasher = Md5::new();
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

/// Parsed dynamic configuration patch returned by CFSMX on HTTP 200 or WSS config/ack frame.
#[derive(Debug, Clone, PartialEq)]
pub struct DynamicConfigPatch {
    /// Collect interval in seconds.
    pub collect_interval: u32,
    /// Report interval in seconds.
    pub report_interval: u32,
    /// Optional WSS push interval in seconds.
    pub wss_report_interval: Option<u32>,
    /// Monthly reset day (`0..=31`).
    pub reset_day: u8,
    /// Schema version declared by server.
    pub schema_version: u8,
    /// Probe nodes.
    pub custom_ct: String,
    pub custom_cu: String,
    pub custom_cm: String,
    pub custom_bd: String,
    pub node_1: String,
    pub node_2: String,
    pub node_3: String,
    pub node_4: String,
    /// Network interface filter.
    pub interface: String,
    /// Transport mode.
    pub connection_mode: ConnectionMode,
    /// Ping mode.
    pub ping_mode: PingMode,
    /// Per-probe latency timeout in milliseconds (`1000..=10000`).
    pub ping_timeout_ms: u32,
    /// Optional one-shot traffic correction in GiB.
    pub correction: Option<TrafficCorrection>,
    /// Computed MD5 of the serialized config fields (excluding correction).
    pub computed_md5: String,
}

/// Complete remote config response metadata extracted from HTTP headers or WSS frames.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteConfigResponse {
    /// Parsed dynamic config patch when body was non-empty.
    pub patch: Option<DynamicConfigPatch>,
    /// Optional custom User-Agent pushed via `X-Ua` or WSS `ack.ua`.
    pub ua: Option<String>,
    /// Auto-discovery status header value, if present.
    pub auto_discovery_status: Option<String>,
    /// Auto-discovery assigned server ID, if present.
    pub auto_discovery_server_id: Option<String>,
    /// Server WSS schedule mode header (`active` / `inactive` / `disabled`).
    pub wss_mode: Option<String>,
    /// Server WSS schedule reason header.
    pub wss_reason: Option<String>,
}

/// Parses an `application/x-www-form-urlencoded` dynamic config payload from CFSMX.
pub fn parse_remote_config_form(
    body: &str,
    expected_md5: Option<&str>,
) -> Result<DynamicConfigPatch, ProtocolError> {
    let mut collect_interval: Option<u32> = None;
    let mut report_interval: Option<u32> = None;
    let mut wss_report_interval: Option<u32> = None;
    let mut reset_day: Option<u8> = None;
    let mut schema_version: u8 = AGENT_CONFIG_SCHEMA_VERSION;
    let mut custom_ct = String::new();
    let mut custom_cu = String::new();
    let mut custom_cm = String::new();
    let mut custom_bd = String::new();
    let mut node_1 = String::new();
    let mut node_2 = String::new();
    let mut node_3 = String::new();
    let mut node_4 = String::new();
    let mut interface = String::new();
    let mut connection_mode = ConnectionMode::Auto;
    let mut ping_mode = PingMode::Tcp;
    let mut ping_timeout_ms = DEFAULT_PING_TIMEOUT_MS;
    let mut rx_correction: Option<f64> = None;
    let mut tx_correction: Option<f64> = None;

    for (k, v) in url::form_urlencoded::parse(body.trim().as_bytes()) {
        match k.as_ref() {
            "ok" | "error" => {
                return Err(ProtocolError::InvalidField {
                    field: "config",
                    reason: "unexpected result field".to_owned(),
                })
            }
            "collect_interval" => {
                collect_interval = Some(parse_u32(&v, "collect_interval")?);
            }
            "report_interval" => {
                report_interval = Some(parse_u32(&v, "report_interval")?);
            }
            "wss_report_interval" => {
                let parsed = parse_u32(&v, "wss_report_interval")?;
                if !(1..=5).contains(&parsed) {
                    return Err(ProtocolError::InvalidField {
                        field: "wss_report_interval",
                        reason: format!("{parsed} out of range 1..=5"),
                    });
                }
                wss_report_interval = Some(parsed);
            }
            "reset_day" => {
                let parsed = parse_u32(&v, "reset_day")?;
                if parsed > 31 {
                    return Err(ProtocolError::InvalidField {
                        field: "reset_day",
                        reason: format!("{parsed} exceeds 31"),
                    });
                }
                reset_day = Some(parsed as u8);
            }
            "schema_version" => {
                let parsed = parse_u32(&v, "schema_version")?;
                if !(3..=u32::from(AGENT_CONFIG_SCHEMA_VERSION)).contains(&parsed) {
                    return Err(ProtocolError::InvalidField {
                        field: "schema_version",
                        reason: format!("unsupported schema version {parsed}"),
                    });
                }
                schema_version = parsed as u8;
            }
            "custom_ct" => custom_ct = normalize_ping_node(&v)?,
            "custom_cu" => custom_cu = normalize_ping_node(&v)?,
            "custom_cm" => custom_cm = normalize_ping_node(&v)?,
            "custom_bd" => custom_bd = normalize_ping_node(&v)?,
            "node_1" => node_1 = normalize_ping_node(&v)?,
            "node_2" => node_2 = normalize_ping_node(&v)?,
            "node_3" => node_3 = normalize_ping_node(&v)?,
            "node_4" => node_4 = normalize_ping_node(&v)?,
            "interface" => interface = normalize_interface_list(&v)?,
            "connection_mode" => connection_mode = ConnectionMode::parse(&v)?,
            "ping_mode" => ping_mode = PingMode::parse(&v)?,
            "ping_timeout_ms" => {
                let parsed = parse_u32(&v, "ping_timeout_ms")?;
                if !(MIN_PING_TIMEOUT_MS..=MAX_PING_TIMEOUT_MS).contains(&parsed) {
                    return Err(ProtocolError::InvalidField {
                        field: "ping_timeout_ms",
                        reason: format!(
                            "{parsed} out of range {MIN_PING_TIMEOUT_MS}..={MAX_PING_TIMEOUT_MS}"
                        ),
                    });
                }
                ping_timeout_ms = parsed;
            }
            "rx_correction" => rx_correction = Some(parse_traffic_correction(&v, "rx_correction")?),
            "tx_correction" => tx_correction = Some(parse_traffic_correction(&v, "tx_correction")?),
            _ => {}
        }
    }

    let collect_interval = collect_interval.unwrap_or(0);
    // 面板各代配置均有上报周期。未知文本不能被默认值补全成有效配置。
    let report_interval = report_interval.ok_or_else(|| ProtocolError::InvalidField {
        field: "report_interval",
        reason: "missing report interval".to_owned(),
    })?;
    if report_interval == 0 {
        return Err(ProtocolError::InvalidField {
            field: "report_interval",
            reason: "must be >= 1".to_owned(),
        });
    }
    let reset_day = reset_day.unwrap_or(1);

    let temp_cfg = AgentConfig {
        collect_interval,
        report_interval,
        wss_report_interval,
        reset_day,
        schema_version,
        custom_ct: custom_ct.clone(),
        custom_cu: custom_cu.clone(),
        custom_cm: custom_cm.clone(),
        custom_bd: custom_bd.clone(),
        node_1: node_1.clone(),
        node_2: node_2.clone(),
        node_3: node_3.clone(),
        node_4: node_4.clone(),
        interface: interface.clone(),
        connection_mode,
        ping_mode,
        ping_timeout_ms,
        ..AgentConfig::default()
    };
    let computed_md5 = compute_config_md5(&temp_cfg);

    if let Some(expected) = expected_md5.map(str::trim).filter(|s| !s.is_empty()) {
        let expected_lower = expected.to_ascii_lowercase();
        if expected_lower != computed_md5 {
            return Err(ProtocolError::ConfigMd5Mismatch {
                expected: expected_lower,
                actual: computed_md5,
            });
        }
    }

    let correction = if rx_correction.is_some() || tx_correction.is_some() {
        Some(TrafficCorrection {
            rx_correction: rx_correction.unwrap_or(0.0),
            tx_correction: tx_correction.unwrap_or(0.0),
        })
    } else {
        None
    };

    Ok(DynamicConfigPatch {
        collect_interval,
        report_interval,
        wss_report_interval,
        reset_day,
        schema_version,
        custom_ct,
        custom_cu,
        custom_cm,
        custom_bd,
        node_1,
        node_2,
        node_3,
        node_4,
        interface,
        connection_mode,
        ping_mode,
        ping_timeout_ms,
        correction,
        computed_md5,
    })
}

fn parse_u32(raw: &str, field: &'static str) -> Result<u32, ProtocolError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| ProtocolError::InvalidField {
            field,
            reason: format!("expected non-negative integer, got '{raw}'"),
        })
}

fn parse_traffic_correction(raw: &str, field: &'static str) -> Result<f64, ProtocolError> {
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| ProtocolError::InvalidField {
            field,
            reason: format!("invalid number '{raw}'"),
        })?;
    if !val.is_finite() || !(0.0..=MAX_TRAFFIC_CORRECTION_GB).contains(&val) {
        return Err(ProtocolError::InvalidField {
            field,
            reason: format!("{val} out of range 0..={MAX_TRAFFIC_CORRECTION_GB}"),
        });
    }
    Ok(val)
}

/// Checks whether a User-Agent matches CFSMX's strict header-and-shell-safe whitelist.
#[must_use]
pub fn is_valid_user_agent(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_USER_AGENT_LENGTH
        && value
            .bytes()
            .all(|b| ALLOWED_UA_CHARS.as_bytes().contains(&b))
}

/// Normalizes a custom User-Agent, falling back to [`DEFAULT_USER_AGENT`] if invalid.
#[must_use]
pub fn normalize_user_agent(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_valid_user_agent(trimmed) {
        trimmed.to_owned()
    } else {
        DEFAULT_USER_AGENT.to_owned()
    }
}

/// Normalizes a comma-separated list of network interface names (deduplicating while keeping order).
pub fn normalize_interface_list(raw: &str) -> Result<String, ProtocolError> {
    let mut seen = Vec::new();
    for part in raw.split(',') {
        let name = part.trim();
        if name.is_empty() {
            continue;
        }
        if name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(ProtocolError::InvalidField {
                field: "interface",
                reason: format!("invalid interface name '{name}'"),
            });
        }
        if !seen.iter().any(|existing: &String| existing == name) {
            seen.push(name.to_owned());
        }
    }
    let joined = seen.join(",");
    if joined.len() > 255 {
        return Err(ProtocolError::InvalidField {
            field: "interface",
            reason: "list exceeds 255 bytes".to_owned(),
        });
    }
    Ok(joined)
}

/// Validates and normalizes a probe node target (`host`, `host:port`, `[ipv6]`, `[ipv6]:port`, or empty).
pub fn normalize_ping_node(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Ok(String::new());
    }
    if trimmed.len() > 60
        || trimmed.contains("://")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'@' | b'?' | b'#' | b'\\'))
    {
        return Err(ProtocolError::InvalidField {
            field: "ping_node",
            reason: format!("invalid characters in '{trimmed}'"),
        });
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(ProtocolError::InvalidField {
                field: "ping_node",
                reason: format!("unclosed IPv6 bracket in '{trimmed}'"),
            });
        };
        let ip: IpAddr = ip_part.parse().map_err(|_| ProtocolError::InvalidField {
            field: "ping_node",
            reason: format!("invalid IPv6 '{ip_part}'"),
        })?;
        if !ip.is_ipv6() {
            return Err(ProtocolError::InvalidField {
                field: "ping_node",
                reason: format!("expected IPv6 in brackets: '{trimmed}'"),
            });
        }
        if after.is_empty() {
            return Ok(format!("[{}]", ip_part.to_ascii_lowercase()));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(ProtocolError::InvalidField {
                field: "ping_node",
                reason: format!("unexpected suffix '{after}'"),
            });
        };
        let port = parse_port(port_str)?;
        return Ok(format!("[{}]:{port}", ip_part.to_ascii_lowercase()));
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        let ip: IpAddr = trimmed.parse().map_err(|_| ProtocolError::InvalidField {
            field: "ping_node",
            reason: format!("invalid bare IPv6 '{trimmed}'"),
        })?;
        if ip.is_ipv6() {
            return Ok(format!("[{}]", trimmed.to_ascii_lowercase()));
        }
    }

    let (host, port_opt) = if colon_count == 1 {
        let Some((h, p)) = trimmed.split_once(':') else {
            return Err(ProtocolError::InvalidField {
                field: "ping_node",
                reason: format!("invalid host:port '{trimmed}'"),
            });
        };
        (h.to_ascii_lowercase(), Some(parse_port(p)?))
    } else {
        (trimmed.to_ascii_lowercase(), None)
    };

    if host.is_empty() {
        return Err(ProtocolError::InvalidField {
            field: "ping_node",
            reason: "empty host".to_owned(),
        });
    }

    let valid_ip = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4());
    let valid_hostname = !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.len() <= 50
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));

    if !valid_ip && !valid_hostname {
        return Err(ProtocolError::InvalidField {
            field: "ping_node",
            reason: format!("invalid host '{host}'"),
        });
    }

    Ok(match port_opt {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

fn parse_port(raw: &str) -> Result<u16, ProtocolError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| ProtocolError::InvalidField {
            field: "ping_node",
            reason: format!("invalid port '{raw}'"),
        })?;
    if port == 0 {
        return Err(ProtocolError::InvalidField {
            field: "ping_node",
            reason: "port must be 1..=65535".to_owned(),
        });
    }
    Ok(port)
}

/// Derives the WSS endpoint URL (with `config_schema` and `config_md5` query parameters) from `worker_url`.
pub fn derive_ws_url(
    worker_url: &str,
    schema: u8,
    config_md5: &str,
) -> Result<String, ProtocolError> {
    let mut parsed =
        Url::parse(worker_url.trim()).map_err(|e| ProtocolError::InvalidUrl(e.to_string()))?;
    if parsed.host_str().is_none() {
        return Err(ProtocolError::InvalidUrl("missing host".to_owned()));
    }
    match parsed.scheme() {
        "https" => {
            parsed
                .set_scheme("wss")
                .map_err(|()| ProtocolError::InvalidUrl("cannot set wss scheme".to_owned()))?;
        }
        "http" => {
            parsed
                .set_scheme("ws")
                .map_err(|()| ProtocolError::InvalidUrl("cannot set ws scheme".to_owned()))?;
        }
        "wss" | "ws" => {}
        other => {
            return Err(ProtocolError::InvalidUrl(format!(
                "unsupported scheme '{other}'"
            )));
        }
    }
    let md5 = if config_md5.trim().is_empty() {
        "none"
    } else {
        config_md5.trim()
    };
    {
        let mut pairs = parsed.query_pairs_mut();
        pairs.append_pair("config_schema", &schema.to_string());
        pairs.append_pair("config_md5", md5);
    }
    Ok(parsed.to_string())
}

/// Derives the default tiered backfill URL (`<origin>/api/agent/backfill`) from `worker_url`,
/// unless an explicit `override_url` is configured.
pub fn derive_backfill_url(worker_url: &str, override_url: &str) -> Result<String, ProtocolError> {
    let trimmed_override = override_url.trim();
    if !trimmed_override.is_empty() {
        let parsed =
            Url::parse(trimmed_override).map_err(|e| ProtocolError::InvalidUrl(e.to_string()))?;
        return Ok(parsed.to_string());
    }
    let mut parsed =
        Url::parse(worker_url.trim()).map_err(|e| ProtocolError::InvalidUrl(e.to_string()))?;
    if parsed.host_str().is_none() {
        return Err(ProtocolError::InvalidUrl("missing host".to_owned()));
    }
    match parsed.scheme() {
        "wss" => {
            parsed
                .set_scheme("https")
                .map_err(|()| ProtocolError::InvalidUrl("cannot set https scheme".to_owned()))?;
        }
        "ws" => {
            parsed
                .set_scheme("http")
                .map_err(|()| ProtocolError::InvalidUrl("cannot set http scheme".to_owned()))?;
        }
        "https" | "http" => {}
        other => {
            return Err(ProtocolError::InvalidUrl(format!(
                "unsupported scheme '{other}'"
            )));
        }
    }
    parsed.set_path("/api/agent/backfill");
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_config_md5_matches_cfsmx_js_with_wss() {
        // Exact JS reference vector from CFSMX src/utils/agentConfig.js:
        // collect_interval=2&report_interval=60&reset_day=1&schema_version=7&custom_ct=203.0.113.1:80&custom_cu=203.0.113.2:80&custom_cm=203.0.113.3:80&custom_bd=example.com:443&interface=eth0&node_1=198.51.100.10:443&node_2=&node_3=&node_4=&connection_mode=auto&wss_report_interval=2&ping_mode=tcp
        let cfg = AgentConfig {
            collect_interval: 2,
            report_interval: 60,
            wss_report_interval: Some(2),
            reset_day: 1,
            schema_version: 7,
            custom_ct: "203.0.113.1:80".to_owned(),
            custom_cu: "203.0.113.2:80".to_owned(),
            custom_cm: "203.0.113.3:80".to_owned(),
            custom_bd: "example.com:443".to_owned(),
            node_1: "198.51.100.10:443".to_owned(),
            node_2: String::new(),
            node_3: String::new(),
            node_4: String::new(),
            interface: "eth0".to_owned(),
            connection_mode: ConnectionMode::Auto,
            ping_mode: PingMode::Tcp,
            ..AgentConfig::default()
        };

        let serialized = serialize_agent_config(&cfg);
        assert_eq!(
            serialized,
            "collect_interval=2&report_interval=60&reset_day=1&schema_version=7&custom_ct=203.0.113.1:80&custom_cu=203.0.113.2:80&custom_cm=203.0.113.3:80&custom_bd=example.com:443&interface=eth0&node_1=198.51.100.10:443&node_2=&node_3=&node_4=&connection_mode=auto&wss_report_interval=2&ping_mode=tcp"
        );
        // Independently verified against Node/CFSMX src/utils/agentConfig.js md5Hash()
        assert_eq!(compute_config_md5(&cfg), "095d847e93174fdcb7cc2947587e0d7d");
    }

    #[test]
    fn golden_config_md5_http_only_omits_wss_interval() {
        let cfg = AgentConfig {
            collect_interval: 0,
            report_interval: 60,
            wss_report_interval: None,
            reset_day: 1,
            schema_version: 7,
            connection_mode: ConnectionMode::Http,
            ping_mode: PingMode::Icmp,
            ..AgentConfig::default()
        };
        let serialized = serialize_agent_config(&cfg);
        assert_eq!(
            serialized,
            "collect_interval=0&report_interval=60&reset_day=1&schema_version=7&custom_ct=&custom_cu=&custom_cm=&custom_bd=&interface=&node_1=&node_2=&node_3=&node_4=&connection_mode=http&ping_mode=icmp"
        );
        // Verify literal JS reference MD5 and roundtrip via parse_remote_config_form
        let md5 = compute_config_md5(&cfg);
        assert_eq!(md5, "17d165a2600d358a921258e65d26489a");
        let patch = parse_remote_config_form(&serialized, Some(&md5)).expect("valid patch");
        assert_eq!(patch.computed_md5, md5);
        assert_eq!(patch.connection_mode, ConnectionMode::Http);
        assert_eq!(patch.ping_mode, PingMode::Icmp);
        assert!(patch.wss_report_interval.is_none());
    }

    #[test]
    fn secret_is_redacted_in_debug() {
        let cfg = AgentConfig {
            secret: "demo_secret_placeholder".to_owned(),
            ..AgentConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("demo_secret_placeholder"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn parse_remote_config_handles_correction_without_breaking_md5() {
        let base = "collect_interval=2&report_interval=60&reset_day=15&schema_version=7&custom_ct=&custom_cu=&custom_cm=&custom_bd=&interface=&node_1=&node_2=&node_3=&node_4=&connection_mode=auto&wss_report_interval=2&ping_mode=tcp";
        let expected_md5 = hex::encode(Md5::digest(base.as_bytes()));
        let with_corr = format!("{base}&rx_correction=12.5&tx_correction=3.25");
        let patch = parse_remote_config_form(&with_corr, Some(&expected_md5))
            .expect("correction does not alter config md5");
        assert_eq!(patch.reset_day, 15);
        let corr = patch.correction.expect("correction present");
        assert!((corr.rx_correction - 12.5).abs() < f64::EPSILON);
        assert!((corr.tx_correction - 3.25).abs() < f64::EPSILON);
    }

    #[test]
    fn schema_v8_serializes_and_validates_ping_timeout_ms() {
        let cfg = AgentConfig {
            collect_interval: 2,
            report_interval: 60,
            wss_report_interval: Some(2),
            reset_day: 1,
            schema_version: 8,
            custom_ct: "203.0.113.1:80".to_owned(),
            connection_mode: ConnectionMode::Auto,
            ping_mode: PingMode::Tcp,
            ping_timeout_ms: 5_000,
            ..AgentConfig::default()
        };
        let serialized = serialize_agent_config(&cfg);
        assert!(serialized.ends_with("&ping_mode=tcp&ping_timeout_ms=5000"));
        let md5 = compute_config_md5(&cfg);
        let patch = parse_remote_config_form(&serialized, Some(&md5)).expect("valid v8 patch");
        assert_eq!(patch.schema_version, 8);
        assert_eq!(patch.ping_timeout_ms, 5_000);
        assert_eq!(patch.computed_md5, md5);

        let bad_low = serialized.replace("ping_timeout_ms=5000", "ping_timeout_ms=500");
        assert!(parse_remote_config_form(&bad_low, None).is_err());
        let bad_high = serialized.replace("ping_timeout_ms=5000", "ping_timeout_ms=20000");
        assert!(parse_remote_config_form(&bad_high, None).is_err());
    }

    #[test]
    fn derive_ws_and_backfill_urls() {
        let ws =
            derive_ws_url("https://example.com/u/custom-path", 7, "abc123").expect("valid ws url");
        assert_eq!(
            ws,
            "wss://example.com/u/custom-path?config_schema=7&config_md5=abc123"
        );
        let bf = derive_backfill_url("https://example.com/u/custom-path", "")
            .expect("valid backfill url");
        assert_eq!(bf, "https://example.com/api/agent/backfill");
    }
}
