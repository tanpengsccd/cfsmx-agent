//! WebSocket protocol frame models for CFSMX `/update` real-time reporting.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Initial server handshake greeting frame on `/update` WSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WssHelloFrame {
    /// Frame type (`"hello"`).
    #[serde(rename = "type")]
    pub frame_type: String,
    /// Server timestamp in Unix milliseconds.
    #[serde(default)]
    pub ts: i64,
    /// Protocol identifier (`"update"`).
    #[serde(default)]
    pub protocol: String,
}

/// Server acknowledgement frame on `/update` WSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WssAckFrame {
    /// Server timestamp in Unix milliseconds.
    #[serde(default)]
    pub ts: i64,
    /// Whether this report triggered a D1 history write.
    #[serde(default)]
    pub persisted: Option<bool>,
    /// Next D1 write window hint in milliseconds.
    #[serde(rename = "nextD1WriteAfterMs", default)]
    pub next_d1_write_after_ms: Option<i64>,
    /// Dynamic next WSS push interval hint in milliseconds.
    #[serde(rename = "nextWssReportAfterMs", default)]
    pub next_wss_report_after_ms: Option<i64>,
    /// True when the server pushed a realtime demand hint rather than acking an upload.
    #[serde(rename = "realtimeHint", default)]
    pub realtime_hint: bool,
    /// Optional custom UA synced independently of `ConfigMD5`.
    #[serde(default)]
    pub ua: Option<String>,
    /// Optional inline form-urlencoded dynamic config body.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional alternative field carrying config body.
    #[serde(default)]
    pub config_body: Option<String>,
    /// Optional config MD5 (`snake_case`).
    #[serde(default)]
    pub config_md5: Option<String>,
    /// Optional config MD5 (camelCase).
    #[serde(rename = "configMd5", default)]
    pub config_md5_camel: Option<String>,
    /// Optional config MD5 (`md5`).
    #[serde(default)]
    pub md5: Option<String>,
    /// Optional structured config payload.
    #[serde(default)]
    pub config: Option<Value>,
}

impl WssAckFrame {
    /// Extracts the config MD5 from whichever alias the server populated.
    #[must_use]
    pub fn effective_md5(&self) -> Option<&str> {
        self.config_md5
            .as_deref()
            .or(self.config_md5_camel.as_deref())
            .or(self.md5.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Extracts the form-urlencoded config body if present.
    #[must_use]
    pub fn effective_config_body(&self) -> Option<&str> {
        self.body
            .as_deref()
            .or(self.config_body.as_deref())
            .or_else(|| self.config.as_ref().and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Server error frame on `/update` WSS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WssErrorFrame {
    /// Server timestamp in Unix milliseconds.
    #[serde(default)]
    pub ts: i64,
    /// Numeric HTTP-like status code (`400`, `401`, `409`, etc.).
    #[serde(default)]
    pub code: u16,
    /// Human-readable error description.
    #[serde(default)]
    pub error: String,
    /// Machine-readable error code (`wss_schedule_inactive`, `wss_disabled`, etc.).
    #[serde(default)]
    pub text: String,
    /// Suggested fallback connection mode.
    #[serde(default)]
    pub connection_mode: Option<String>,
}

impl WssErrorFrame {
    /// Returns true if this error frame indicates the WSS schedule window is closed or disabled.
    #[must_use]
    pub fn is_schedule_inactive(&self) -> bool {
        if self.code != 409 {
            return false;
        }
        let reason = if self.text.is_empty() {
            self.error.trim()
        } else {
            self.text.trim()
        };
        matches!(
            reason.to_ascii_lowercase().as_str(),
            "wss_schedule_inactive" | "wss_schedule_empty" | "wss_disabled"
        )
    }
}

/// Any server-sent WSS frame on `/update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WssServerFrame {
    /// Handshake hello frame.
    Hello(WssHelloFrame),
    /// Report acknowledgement or realtime hint frame.
    Ack(WssAckFrame),
    /// Standalone remote config push frame.
    Config(WssAckFrame),
    /// Protocol or schedule error frame.
    Error(WssErrorFrame),
    /// Unrecognized frame type (forward-compatible ignore).
    Unknown(String),
}

impl WssServerFrame {
    /// Parses a JSON text frame from the CFSMX WSS server.
    pub fn parse_json(raw: &str) -> Result<Self, serde_json::Error> {
        let value: Value = serde_json::from_str(raw)?;
        let frame_type = value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        match frame_type.as_str() {
            "hello" => Ok(Self::Hello(serde_json::from_value(value)?)),
            "ack" if value.get("ok").is_some_and(|v| v != true) => {
                Ok(Self::Error(serde_json::from_value(value)?))
            }
            "ack" if value.get("correction") == Some(&Value::Bool(true)) => {
                Ok(Self::Unknown(frame_type))
            }
            "ack" => Ok(Self::Ack(serde_json::from_value(value)?)),
            "config" | "remote_config" => Ok(Self::Config(serde_json::from_value(value)?)),
            "error" => Ok(Self::Error(serde_json::from_value(value)?)),
            _ => Ok(Self::Unknown(frame_type)),
        }
    }
}
