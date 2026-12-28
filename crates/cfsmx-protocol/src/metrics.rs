//! Metric sample and update payload models matching CFSMX ingestion schema.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::sanitize_secret_redacted;

/// Disk I/O counters reported inside `metrics.disk`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskIoStats {
    /// Read throughput in bytes/sec.
    pub read_bps: u64,
    /// Write throughput in bytes/sec.
    pub write_bps: u64,
    /// Read operations per second.
    pub read_iops: f64,
    /// Write operations per second.
    pub write_iops: f64,
    /// Average I/O await time in milliseconds.
    pub await_ms: f64,
    /// Estimated device utilization percentage (`0.0..=100.0`).
    pub util: f64,
}

/// Probe latency or packet-loss field matching CFSMX's tri-state semantics:
/// - `Disabled` serializes as `false` (node unconfigured / disabled)
/// - `Missing` serializes as `null` (probe failed / no measurement)
/// - `Value(n)` serializes as integer `n` (RTT in ms or loss percentage `0..=100`)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProbeMetric {
    /// Target is disabled / not configured (`false`).
    #[default]
    Disabled,
    /// Target is configured but probe failed (`null`).
    Missing,
    /// Measured non-negative integer value (ms or loss %).
    Value(i64),
}

impl ProbeMetric {
    /// Returns the numeric value if present.
    #[must_use]
    pub const fn as_value(self) -> Option<i64> {
        match self {
            Self::Value(v) => Some(v),
            Self::Disabled | Self::Missing => None,
        }
    }
}

impl Serialize for ProbeMetric {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match *self {
            Self::Disabled => serializer.serialize_bool(false),
            Self::Missing => serializer.serialize_none(),
            Self::Value(v) => serializer.serialize_i64(v),
        }
    }
}

impl<'de> Deserialize<'de> for ProbeMetric {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::Bool(false) => Ok(Self::Disabled),
            serde_json::Value::Null
            | serde_json::Value::Bool(true)
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_) => Ok(Self::Missing),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Self::Value(i))
                } else if let Some(f) = n.as_f64() {
                    Ok(Self::Value(f.round() as i64))
                } else {
                    Ok(Self::Missing)
                }
            }
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.eq_ignore_ascii_case("false") {
                    Ok(Self::Disabled)
                } else if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                    Ok(Self::Missing)
                } else if let Ok(v) = trimmed.parse::<i64>() {
                    Ok(Self::Value(v))
                } else if let Ok(f) = trimmed.parse::<f64>() {
                    Ok(Self::Value(f.round() as i64))
                } else {
                    Ok(Self::Missing)
                }
            }
        }
    }
}

/// Complete host metrics snapshot matching CFSMX `metricsIngestion.js` and `historyFields.js`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct MetricSample {
    /// Sample timestamp in Unix milliseconds.
    #[serde(default)]
    pub timestamp: i64,
    /// CPU usage percentage (`0.0..=100.0`).
    pub cpu: f64,
    /// Resource scope (`"machine"` or `"account"`).
    pub scope: String,
    /// Total RAM in MiB.
    pub ram_total: u64,
    /// Used RAM in MiB.
    pub ram_used: u64,
    /// Total Swap in MiB.
    pub swap_total: u64,
    /// Used Swap in MiB.
    pub swap_used: u64,
    /// Total Disk in MiB.
    pub disk_total: u64,
    /// Used Disk in MiB.
    pub disk_used: u64,
    /// Disk I/O statistics object.
    pub disk: DiskIoStats,
    /// Load average string `"1m 5m 15m"`.
    pub load_avg: String,
    /// Host boot timestamp in Unix milliseconds (string for CFSMX compatibility).
    pub boot_time: String,
    /// Cumulative network RX bytes.
    pub net_rx: u64,
    /// Cumulative network TX bytes.
    pub net_tx: u64,
    /// Current billing-period RX bytes.
    #[serde(skip)]
    pub net_rx_monthly: u64,
    /// Current billing-period TX bytes.
    #[serde(skip)]
    pub net_tx_monthly: u64,
    /// 旧账尚未读回时，两项累计均不可用。
    #[serde(skip)]
    pub net_monthly_unavailable: bool,
    /// Instantaneous inbound speed in bytes/sec.
    pub net_in_speed: u64,
    /// Instantaneous outbound speed in bytes/sec.
    pub net_out_speed: u64,
    /// Operating system display name.
    pub os: String,
    /// CPU architecture string (`amd64`, `arm64`, `armv7`, etc.).
    pub arch: String,
    /// Kernel version string.
    pub kernel_version: String,
    /// CPU model name.
    pub cpu_info: String,
    /// Logical CPU core count.
    pub cpu_cores: u32,
    /// GPU summary JSON or string (empty string when no GPU).
    pub gpu_info: String,
    /// Running process count.
    pub processes: u32,
    /// Active TCP connection count.
    pub tcp_conn: u32,
    /// Active UDP socket count.
    pub udp_conn: u32,
    /// Public IPv4 address or `"0"`.
    pub ip_v4: String,
    /// Public IPv6 address or `"0"`.
    pub ip_v6: String,
    /// Probe RTT metrics.
    pub ping_ct: ProbeMetric,
    pub ping_cu: ProbeMetric,
    pub ping_cm: ProbeMetric,
    pub ping_bd: ProbeMetric,
    pub ping_node_1: ProbeMetric,
    pub ping_node_2: ProbeMetric,
    pub ping_node_3: ProbeMetric,
    pub ping_node_4: ProbeMetric,
    /// Probe packet loss metrics (`0..=100`).
    pub loss_ct: ProbeMetric,
    pub loss_cu: ProbeMetric,
    pub loss_cm: ProbeMetric,
    pub loss_bd: ProbeMetric,
    pub loss_node_1: ProbeMetric,
    pub loss_node_2: ProbeMetric,
    pub loss_node_3: ProbeMetric,
    pub loss_node_4: ProbeMetric,
}

crate::monthly::monthly_wire!(MetricSample, "MetricSample");

impl Default for MetricSample {
    fn default() -> Self {
        Self {
            timestamp: 0,
            cpu: 0.0,
            scope: "machine".to_owned(),
            ram_total: 0,
            ram_used: 0,
            swap_total: 0,
            swap_used: 0,
            disk_total: 0,
            disk_used: 0,
            disk: DiskIoStats::default(),
            load_avg: "0.00 0.00 0.00".to_owned(),
            boot_time: "0".to_owned(),
            net_rx: 0,
            net_tx: 0,
            net_rx_monthly: 0,
            net_tx_monthly: 0,
            net_monthly_unavailable: false,
            net_in_speed: 0,
            net_out_speed: 0,
            os: String::new(),
            arch: String::new(),
            kernel_version: String::new(),
            cpu_info: String::new(),
            cpu_cores: 0,
            gpu_info: String::new(),
            processes: 0,
            tcp_conn: 0,
            udp_conn: 0,
            ip_v4: "0".to_owned(),
            ip_v6: "0".to_owned(),
            ping_ct: ProbeMetric::Disabled,
            ping_cu: ProbeMetric::Disabled,
            ping_cm: ProbeMetric::Disabled,
            ping_bd: ProbeMetric::Disabled,
            ping_node_1: ProbeMetric::Disabled,
            ping_node_2: ProbeMetric::Disabled,
            ping_node_3: ProbeMetric::Disabled,
            ping_node_4: ProbeMetric::Disabled,
            loss_ct: ProbeMetric::Disabled,
            loss_cu: ProbeMetric::Disabled,
            loss_cm: ProbeMetric::Disabled,
            loss_bd: ProbeMetric::Disabled,
            loss_node_1: ProbeMetric::Disabled,
            loss_node_2: ProbeMetric::Disabled,
            loss_node_3: ProbeMetric::Disabled,
            loss_node_4: ProbeMetric::Disabled,
        }
    }
}

/// Timestamped entry inside `UpdatePayload.samples`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimedMetricSample {
    /// Sample timestamp in Unix milliseconds.
    pub ts: i64,
    /// Full metric snapshot.
    pub metrics: MetricSample,
}

/// Agent clock metadata reported alongside metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSnapshot {
    /// Local wall-clock timestamp in Unix milliseconds.
    pub local_ms: i64,
    /// Calibrated timestamp in Unix milliseconds.
    pub corrected_ms: i64,
    /// Estimated clock offset against server `Date` header in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_ms: Option<i64>,
}

/// JSON payload posted to `POST /update` (or sent over WSS `/update`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdatePayload {
    /// Server UUID (empty during auto-discovery).
    pub id: String,
    /// Panel API secret (redacted in `Debug`).
    pub secret: String,
    /// Optional explicit server name (sent only when `id` is empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Clock diagnostic snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<ClockSnapshot>,
    /// Latest metric snapshot.
    pub metrics: MetricSample,
    /// Current collect interval in seconds.
    pub collect_interval: u32,
    /// Current report interval in seconds.
    pub report_interval: u32,
    /// Schema version string (`"7"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_schema: Option<String>,
    /// Current config MD5 digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_md5: Option<String>,
    /// Optional sub-interval batch samples.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<TimedMetricSample>,
}

impl fmt::Debug for UpdatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdatePayload")
            .field("id", &self.id)
            .field("secret", &sanitize_secret_redacted(&self.secret))
            .field("name", &self.name)
            .field("collect_interval", &self.collect_interval)
            .field("report_interval", &self.report_interval)
            .field("config_schema", &self.config_schema)
            .field("config_md5", &self.config_md5)
            .field("samples_len", &self.samples.len())
            .finish_non_exhaustive()
    }
}

/// Payload acknowledging a server-dispatched monthly traffic correction.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrectionAckPayload {
    /// Server UUID.
    pub id: String,
    /// Panel API secret.
    pub secret: String,
    /// Applied RX correction in GiB.
    pub rx_correction: f64,
    /// Applied TX correction in GiB.
    pub tx_correction: f64,
}

impl fmt::Debug for CorrectionAckPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CorrectionAckPayload")
            .field("id", &self.id)
            .field("secret", &sanitize_secret_redacted(&self.secret))
            .field("rx_correction", &self.rx_correction)
            .field("tx_correction", &self.tx_correction)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_metric_serializes_tristate() {
        assert_eq!(
            serde_json::to_string(&ProbeMetric::Disabled).expect("serialize"),
            "false"
        );
        assert_eq!(
            serde_json::to_string(&ProbeMetric::Missing).expect("serialize"),
            "null"
        );
        assert_eq!(
            serde_json::to_string(&ProbeMetric::Value(42)).expect("serialize"),
            "42"
        );
        assert_eq!(
            serde_json::from_str::<ProbeMetric>("false").expect("parse"),
            ProbeMetric::Disabled
        );
        assert_eq!(
            serde_json::from_str::<ProbeMetric>("null").expect("parse"),
            ProbeMetric::Missing
        );
        assert_eq!(
            serde_json::from_str::<ProbeMetric>("\"28\"").expect("parse"),
            ProbeMetric::Value(28)
        );
    }
}
