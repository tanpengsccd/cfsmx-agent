//! HTTP POST and WSS `/update` transport implementing the CFSMX Schema v7 contract.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use cfsmx_protocol::metrics::CorrectionAckPayload;
use cfsmx_protocol::{
    derive_ws_url, is_valid_user_agent, parse_remote_config_form, AgentConfig,
    RemoteConfigResponse, UpdatePayload, WssServerFrame, AGENT_AUTO_DISCOVERY_HEADER,
    AGENT_AUTO_DISCOVERY_SERVER_ID_HEADER, AGENT_CONFIG_MD5_HEADER, AGENT_CONFIG_SCHEMA_HEADER,
    AGENT_CONFIG_SCHEMA_VERSION, AGENT_FALLBACK_REASON_HEADER, AGENT_SECRET_HEADER,
    AGENT_UA_HEADER, AGENT_VERSION_HEADER, AGENT_WSS_MODE_HEADER, AGENT_WSS_REASON_HEADER,
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use http::header::{HeaderName, HeaderValue, USER_AGENT};
use reqwest::StatusCode;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tracing::{debug, warn};

use crate::AGENT_VERSION;

const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
const WSS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WSS_HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Outcome of a single HTTP `POST /update` attempt.
#[derive(Debug)]
pub enum HttpReportOutcome {
    /// Server accepted the report (`200` or `204`).
    Accepted {
        /// HTTP status code (`200` or `204`).
        status: u16,
        /// Parsed config/UA/auto-discovery metadata.
        remote: RemoteConfigResponse,
        /// Estimated clock offset (`server_date - local_now`) in seconds, if `Date` header was present.
        clock_skew_secs: Option<i64>,
    },
    /// Retryable transient failure (network error, `429`, `503`, `5xx`); caller should buffer into spool.
    Retryable {
        /// Optional HTTP status code (`None` for transport/timeout errors).
        status: Option<u16>,
        /// Optional `Retry-After` seconds header.
        retry_after_secs: Option<u64>,
        /// Human-readable error summary.
        reason: String,
    },
    /// Non-retryable client/auth/config error (`400`, `401`, `403`, `404`, `413`).
    Rejected {
        /// HTTP status code.
        status: u16,
        /// Optional auto-discovery metadata attached even on 404/4xx.
        remote: RemoteConfigResponse,
        /// Response snippet.
        reason: String,
    },
}

/// HTTP reporter client backed by pure-Rust `reqwest` + `rustls`.
#[derive(Debug, Clone)]
pub struct HttpReporter {
    client: reqwest::Client,
}

impl Default for HttpReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpReporter {
    /// Creates a new HTTP reporter.
    #[must_use]
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }

    /// Returns a reference to the underlying `reqwest::Client`.
    #[must_use]
    pub const fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Posts an [`UpdatePayload`] to `cfg.worker_url` with full Schema v7 headers.
    pub async fn post_update(
        &self,
        cfg: &AgentConfig,
        payload: &UpdatePayload,
        fallback_reason: Option<&str>,
    ) -> HttpReportOutcome {
        let md5 = if cfg.config_md5.trim().is_empty() {
            "none"
        } else {
            cfg.config_md5.trim()
        };

        let mut req = self
            .client
            .post(&cfg.worker_url)
            .header(USER_AGENT, &cfg.ua)
            .header(
                AGENT_CONFIG_SCHEMA_HEADER,
                AGENT_CONFIG_SCHEMA_VERSION.to_string(),
            )
            .header(AGENT_CONFIG_MD5_HEADER, md5)
            .header(AGENT_VERSION_HEADER, AGENT_VERSION)
            .json(payload);

        if let Some(reason) = fallback_reason {
            req = req.header(AGENT_FALLBACK_REASON_HEADER, reason);
        }

        let started = Instant::now();
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return HttpReportOutcome::Retryable {
                    status: None,
                    retry_after_secs: None,
                    reason: format!("network error: {err}"),
                };
            }
        };

        let status = resp.status();
        let headers = resp.headers().clone();
        let clock_skew_secs = parse_clock_skew_secs(&headers, started.elapsed());
        let retry_after_secs = headers
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let auto_discovery_status = header_str(&headers, AGENT_AUTO_DISCOVERY_HEADER);
        let auto_discovery_server_id = header_str(&headers, AGENT_AUTO_DISCOVERY_SERVER_ID_HEADER);
        let wss_mode = header_str(&headers, AGENT_WSS_MODE_HEADER);
        let wss_reason = header_str(&headers, AGENT_WSS_REASON_HEADER);
        let ua = header_str(&headers, AGENT_UA_HEADER).filter(|v| is_valid_user_agent(v));
        let expected_md5 = header_str(&headers, AGENT_CONFIG_MD5_HEADER);

        let body_text = resp.text().await.unwrap_or_default();

        if status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::SERVICE_UNAVAILABLE
            || status.is_server_error()
        {
            return HttpReportOutcome::Retryable {
                status: Some(status.as_u16()),
                retry_after_secs,
                reason: format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    truncate_text(&body_text, 160)
                ),
            };
        }

        if !status.is_success() {
            return HttpReportOutcome::Rejected {
                status: status.as_u16(),
                remote: RemoteConfigResponse {
                    patch: None,
                    ua: None,
                    auto_discovery_status,
                    auto_discovery_server_id,
                    wss_mode,
                    wss_reason,
                },
                reason: format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    truncate_text(&body_text, 160)
                ),
            };
        }

        let trimmed = body_text.trim();
        let patch = if status == StatusCode::NO_CONTENT
            || trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("OK")
            || trimmed == "{}"
        {
            None
        } else {
            match parse_remote_config_form(trimmed, expected_md5.as_deref()) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    warn!(error = %err, "ignored invalid dynamic config payload from server");
                    None
                }
            }
        };

        HttpReportOutcome::Accepted {
            status: status.as_u16(),
            remote: RemoteConfigResponse {
                patch,
                ua,
                auto_discovery_status,
                auto_discovery_server_id,
                wss_mode,
                wss_reason,
            },
            clock_skew_secs,
        }
    }

    /// Sends a traffic-correction ACK (`{id, secret, rx_correction, tx_correction}`) to clear pending server corrections.
    pub async fn post_correction_ack(
        &self,
        cfg: &AgentConfig,
        rx_correction: f64,
        tx_correction: f64,
    ) -> Result<()> {
        let payload = CorrectionAckPayload {
            id: cfg.server_id.clone(),
            secret: cfg.secret.clone(),
            rx_correction,
            tx_correction,
        };
        let resp = self
            .client
            .post(&cfg.worker_url)
            .header(USER_AGENT, &cfg.ua)
            .header(AGENT_VERSION_HEADER, AGENT_VERSION)
            .json(&payload)
            .send()
            .await
            .context("failed to send traffic correction ack")?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "traffic correction ack rejected with HTTP {}",
                resp.status()
            );
        }
        Ok(())
    }
}

/// Result of attempting to establish a CFSMX `/update` WSS session.
#[derive(Debug)]
pub enum WssConnectOutcome {
    /// Connected and received valid `{"type":"hello","protocol":"update"}`.
    Connected {
        /// Active WebSocket stream.
        stream: Box<WssSession>,
        /// Optional clock skew computed from HTTP 101 handshake `Date` header.
        clock_skew_secs: Option<i64>,
    },
    /// Server returned `409 Conflict` indicating WSS schedule window is inactive or disabled.
    ScheduleInactive {
        /// Reason (`wss_schedule_inactive`, `wss_disabled`, etc.).
        reason: String,
        /// Optional `Retry-After` hint in seconds.
        retry_after_secs: Option<u64>,
    },
    /// Handshake rejected with auth/config status (`401`/`403`/`404`).
    AuthRejected {
        /// HTTP status code.
        status: u16,
    },
    /// Transient network or protocol failure.
    Failed(String),
}

/// Active CFSMX `/update` WebSocket session.
#[derive(Debug)]
pub struct WssSession {
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

impl WssSession {
    /// Connects to the panel's WSS `/update` endpoint with `X-CFSM-Secret` and Schema v7 headers,
    /// and awaits the initial `hello` frame.
    pub async fn connect(cfg: &AgentConfig) -> WssConnectOutcome {
        let ws_url = match derive_ws_url(
            &cfg.worker_url,
            AGENT_CONFIG_SCHEMA_VERSION,
            &cfg.config_md5,
        ) {
            Ok(u) => u,
            Err(err) => return WssConnectOutcome::Failed(err.to_string()),
        };

        let mut req = match ws_url.into_client_request() {
            Ok(r) => r,
            Err(err) => return WssConnectOutcome::Failed(format!("invalid ws request: {err}")),
        };

        {
            let headers = req.headers_mut();
            insert_header(headers, "User-Agent", &cfg.ua);
            insert_header(
                headers,
                AGENT_CONFIG_SCHEMA_HEADER,
                &AGENT_CONFIG_SCHEMA_VERSION.to_string(),
            );
            let md5 = if cfg.config_md5.trim().is_empty() {
                "none"
            } else {
                cfg.config_md5.trim()
            };
            insert_header(headers, AGENT_CONFIG_MD5_HEADER, md5);
            insert_header(headers, AGENT_VERSION_HEADER, AGENT_VERSION);
            // Always send X-CFSM-Secret on handshake when secret is configured (matches docs/cfsm-agent-handshake.patch)
            if !cfg.secret.is_empty() {
                insert_header(headers, AGENT_SECRET_HEADER, &cfg.secret);
            }
        }

        let started = Instant::now();
        let connect_res = tokio::time::timeout(WSS_HANDSHAKE_TIMEOUT, connect_async(req)).await;
        let (mut ws, response) = match connect_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => {
                let code = resp.status().as_u16();
                if code == 409 {
                    let reason = resp
                        .headers()
                        .get(AGENT_WSS_REASON_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("wss_schedule_inactive")
                        .to_owned();
                    let retry_after_secs = resp
                        .headers()
                        .get("Retry-After")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    return WssConnectOutcome::ScheduleInactive {
                        reason,
                        retry_after_secs,
                    };
                }
                if matches!(code, 401 | 403 | 404) {
                    return WssConnectOutcome::AuthRejected { status: code };
                }
                return WssConnectOutcome::Failed(format!("WSS handshake HTTP {code}"));
            }
            Ok(Err(err)) => return WssConnectOutcome::Failed(format!("WSS connect error: {err}")),
            Err(_) => return WssConnectOutcome::Failed("WSS handshake timed out".to_owned()),
        };

        let clock_skew_secs = parse_clock_skew_secs(response.headers(), started.elapsed());

        // Wait for server hello frame: {"type":"hello","protocol":"update"}
        let hello_res = tokio::time::timeout(WSS_HELLO_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                let msg = msg?;
                match msg {
                    Message::Text(txt) => {
                        let frame = WssServerFrame::parse_json(&txt)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                        return Ok::<WssServerFrame, Box<dyn std::error::Error + Send + Sync>>(
                            frame,
                        );
                    }
                    Message::Ping(p) => {
                        let _ = ws.send(Message::Pong(p)).await;
                    }
                    Message::Close(_) => {
                        return Err("WSS closed before hello".into());
                    }
                    _ => {}
                }
            }
            Err("WSS EOF before hello".into())
        })
        .await;

        match hello_res {
            Ok(Ok(WssServerFrame::Hello(hello))) if hello.protocol == "update" => {
                debug!(ts = hello.ts, "WSS hello received");
                WssConnectOutcome::Connected {
                    stream: Box::new(Self { ws }),
                    clock_skew_secs,
                }
            }
            Ok(Ok(WssServerFrame::Error(err))) if err.is_schedule_inactive() => {
                WssConnectOutcome::ScheduleInactive {
                    reason: err.text,
                    retry_after_secs: None,
                }
            }
            Ok(Ok(other)) => {
                WssConnectOutcome::Failed(format!("unexpected WSS hello frame: {other:?}"))
            }
            Ok(Err(err)) => WssConnectOutcome::Failed(format!("WSS hello error: {err}")),
            Err(_) => WssConnectOutcome::Failed("WSS hello timed out".to_owned()),
        }
    }

    /// Sends a serialized [`UpdatePayload`] text frame over the active WebSocket.
    pub async fn send_update(&mut self, payload: &UpdatePayload) -> Result<()> {
        let json = serde_json::to_string(payload)?;
        tokio::time::timeout(
            Duration::from_secs(8),
            self.ws.send(Message::Text(json.into())),
        )
        .await
        .context("WSS send timed out")??;
        Ok(())
    }

    /// Reads the next parsed server frame (handling Ping/Pong transparently).
    pub async fn next_frame(&mut self, idle_timeout: Duration) -> Result<Option<WssServerFrame>> {
        let fut = async {
            while let Some(item) = self.ws.next().await {
                let msg = item?;
                match msg {
                    Message::Text(txt) => {
                        let frame = WssServerFrame::parse_json(&txt)?;
                        return Ok(Some(frame));
                    }
                    Message::Ping(p) => {
                        let _ = self.ws.send(Message::Pong(p)).await;
                    }
                    Message::Pong(_) | Message::Binary(_) | Message::Frame(_) => {}
                    Message::Close(_) => return Ok(None),
                }
            }
            Ok(None)
        };
        tokio::time::timeout(idle_timeout, fut)
            .await
            .context("WSS read idle timeout")?
    }

    /// Closes the WebSocket cleanly.
    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}

fn insert_header(headers: &mut http::HeaderMap, name: &str, value: &str) {
    if let (Ok(hname), Ok(hval)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(hname, hval);
    }
}

fn header_str(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Parses an HTTP `Date` header and computes `(server_time - local_now)` in seconds.
#[must_use]
pub fn parse_clock_skew_secs(headers: &http::HeaderMap, rtt: Duration) -> Option<i64> {
    let raw = headers.get("date").and_then(|v| v.to_str().ok())?;
    let server_dt = DateTime::parse_from_rfc2822(raw).ok()?.with_timezone(&Utc);
    let half_rtt_ms = (rtt.as_millis() as i64) / 2;
    let estimated_server_ms = server_dt.timestamp_millis() + half_rtt_ms;
    let local_ms = Utc::now().timestamp_millis();
    Some((estimated_server_ms - local_ms) / 1000)
}

fn truncate_text(s: &str, max_len: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_len {
        trimmed.to_owned()
    } else {
        format!("{}...", &trimmed[..max_len])
    }
}
