//! Schema v8 protocol types, `ConfigMD5` hashing, and tiered backfill contracts for CFSMX.

pub mod backfill;
pub mod config;
pub mod metrics;
mod monthly;
pub mod wss;

pub use backfill::{
    BackfillDailyRollup, BackfillHistoryBucket, BackfillPoint, BackfillRequest, BackfillResponse,
    BackfillTier, BACKFILL_SCHEMA_VERSION,
};
pub use config::{
    compute_config_md5, derive_backfill_url, derive_ws_url, is_valid_user_agent,
    normalize_interface_list, normalize_ping_node, normalize_ping_timeout_ms, normalize_user_agent,
    parse_remote_config_form, sanitize_secret_redacted, serialize_agent_config, AgentConfig,
    ConnectionMode, DynamicConfigPatch, PingMode, ProtocolError, RemoteConfigResponse,
    TrafficCorrection, AGENT_AUTO_DISCOVERY_HEADER, AGENT_AUTO_DISCOVERY_SERVER_ID_HEADER,
    AGENT_CONFIG_MD5_HEADER, AGENT_CONFIG_SCHEMA_HEADER, AGENT_CONFIG_SCHEMA_VERSION,
    AGENT_FALLBACK_REASON_HEADER, AGENT_SECRET_HEADER, AGENT_UA_HEADER, AGENT_VERSION_HEADER,
    AGENT_WSS_MODE_HEADER, AGENT_WSS_REASON_HEADER, DEFAULT_PING_TIMEOUT_MS,
    DEFAULT_REPORT_INTERVAL_SEC, DEFAULT_USER_AGENT, DEFAULT_WSS_REPORT_INTERVAL_SEC,
    MAX_PING_TIMEOUT_MS, MAX_TRAFFIC_CORRECTION_GB, MIN_PING_TIMEOUT_MS,
};
pub use metrics::{
    ClockSnapshot, DiskIoStats, MetricSample, ProbeMetric, TimedMetricSample, UpdatePayload,
};
pub use wss::{WssAckFrame, WssErrorFrame, WssHelloFrame, WssServerFrame};
