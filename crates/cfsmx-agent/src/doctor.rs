//! Read-only `doctor` diagnostics inspecting panel connectivity, clock skew, permissions,
//! disk headroom, service status, and NVIDIA GPU availability.

use std::fmt::Write as _;
use std::fs;
use std::time::{Duration, Instant};

use cfsmx_collect::{probe_nvidia_gpu, GpuProbeStatus};
use cfsmx_protocol::{
    derive_ws_url, AgentConfig, AGENT_CONFIG_SCHEMA_VERSION, AGENT_SECRET_HEADER,
};
use cfsmx_spool::{SpoolConfig, SpoolStore, DEFAULT_MIN_FREE_DISK_PERCENT};
use http::header::{HeaderName, HeaderValue, USER_AGENT};
use serde::Serialize;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::config_store::read_config;
use crate::paths::InstancePaths;
use crate::service::{detect_service_manager, query_service_status};
use crate::transport::parse_clock_skew_secs;
use crate::{AGENT_BUILD_TARGET, AGENT_GIT_SHA, AGENT_VERSION};

/// Severity status of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

/// Single diagnostic check item.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
}

/// Full read-only `doctor` report.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub commit: String,
    pub target: String,
    pub service_name: String,
    pub service_manager: String,
    pub checks: Vec<DoctorCheck>,
}

/// Executes all read-only diagnostic checks for `paths`.
pub async fn run_doctor(paths: &InstancePaths) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Config readability & parsing
    let cfg = match read_config(&paths.config_file) {
        Ok(c) => {
            checks.push(DoctorCheck {
                name: "config_file",
                status: CheckStatus::Ok,
                detail: format!(
                    "{} (server_id={}, mode={})",
                    paths.config_file.display(),
                    if c.server_id.is_empty() {
                        "<auto-discovery>"
                    } else {
                        &c.server_id
                    },
                    c.connection_mode
                ),
                advice: None,
            });
            Some(c)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "config_file",
                status: CheckStatus::Fail,
                detail: format!("unreadable ({}): {err}", paths.config_file.display()),
                advice: Some("Run `cfsmx-agent install -secret=... -url=...` first".to_owned()),
            });
            None
        }
    };

    // 2. Spool directory permissions & disk free space %
    match SpoolStore::open(SpoolConfig::with_defaults(&paths.spool_dir)) {
        Ok(store) => {
            let spool_bytes = store.total_bytes().unwrap_or(0);
            let shards = store.list_shards().map_or(0, |s| s.len());
            let free_pct = store.free_disk_percent();
            let (status, advice) = match free_pct {
                Some(pct) if pct < DEFAULT_MIN_FREE_DISK_PERCENT => (
                    CheckStatus::Fail,
                    Some(
                        "Free up disk space; spool writes are paused below 5% free space"
                            .to_owned(),
                    ),
                ),
                Some(pct) if pct < 10.0 => (
                    CheckStatus::Warn,
                    Some("Disk headroom is below 10%; monitor host storage".to_owned()),
                ),
                _ => (CheckStatus::Ok, None),
            };
            let writable =
                fs::metadata(&paths.spool_dir).is_ok_and(|m| !m.permissions().readonly());
            checks.push(DoctorCheck {
                name: "spool_storage",
                status: if writable { status } else { CheckStatus::Fail },
                detail: format!(
                    "dir={}, writable={writable}, shards={shards}, used={} KiB, disk_free={}",
                    paths.spool_dir.display(),
                    spool_bytes / 1024,
                    free_pct.map_or_else(|| "unknown".to_owned(), |p| format!("{p:.1}%"))
                ),
                advice: if writable {
                    advice
                } else {
                    Some("Fix ownership/permissions on the spool directory".to_owned())
                },
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "spool_storage",
                status: CheckStatus::Fail,
                detail: format!("cannot access {}: {err}", paths.spool_dir.display()),
                advice: Some("Check directory permissions for the agent user".to_owned()),
            });
        }
    }

    // 3. Service manager status
    let mgr = detect_service_manager(paths);
    let svc_status = query_service_status(paths);
    checks.push(DoctorCheck {
        name: "service_status",
        status: if svc_status == "active" {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: format!(
            "manager={}, service={}, state={svc_status}",
            mgr.as_str(),
            paths.service_name
        ),
        advice: (svc_status != "active")
            .then(|| "Start the service or run `cfsmx-agent install`".to_owned()),
    });

    // 4. Panel HTTP reachability & HTTP Date clock skew
    if let Some(cfg) = &cfg {
        checks.push(check_panel_http_and_clock(cfg).await);
        checks.push(check_panel_wss(cfg).await);
    }

    // 5. GPU availability
    let gpu = probe_nvidia_gpu().await;
    match gpu {
        GpuProbeStatus::Available { count, .. } => checks.push(DoctorCheck {
            name: "gpu_nvidia",
            status: CheckStatus::Ok,
            detail: format!("{count} NVIDIA GPU(s) detected"),
            advice: None,
        }),
        GpuProbeStatus::Unavailable(reason) => checks.push(DoctorCheck {
            name: "gpu_nvidia",
            status: CheckStatus::Ok,
            detail: format!("skipped ({reason})"),
            advice: None,
        }),
    }

    DoctorReport {
        version: AGENT_VERSION.to_owned(),
        commit: AGENT_GIT_SHA.to_owned(),
        target: AGENT_BUILD_TARGET.to_owned(),
        service_name: paths.service_name.clone(),
        service_manager: mgr.as_str().to_owned(),
        checks,
    }
}

async fn check_panel_http_and_clock(cfg: &AgentConfig) -> DoctorCheck {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    // Prefer lightweight read-only GET /api/config (CFSMX returns 200 JSON + Date header),
    // falling back to GET / if a custom reverse-proxy panel does not expose /api/config.
    let (config_url, root_url) = match url::Url::parse(&cfg.worker_url) {
        Ok(u) => {
            let mut cfg_u = u.clone();
            cfg_u.set_path("/api/config");
            cfg_u.set_query(None);
            let mut root_u = u;
            root_u.set_path("/");
            root_u.set_query(None);
            (cfg_u.to_string(), Some(root_u.to_string()))
        }
        Err(_) => (cfg.worker_url.clone(), None),
    };

    let mut probe_url = config_url;
    let mut started = Instant::now();
    let mut result = client
        .get(&probe_url)
        .header(USER_AGENT, &cfg.ua)
        .send()
        .await;

    if let Ok(resp) = &result {
        if matches!(resp.status().as_u16(), 404 | 405) {
            if let Some(fallback) = root_url {
                probe_url = fallback;
                started = Instant::now();
                result = client
                    .get(&probe_url)
                    .header(USER_AGENT, &cfg.ua)
                    .send()
                    .await;
            }
        }
    }

    match result {
        Ok(resp) => {
            let rtt = started.elapsed();
            let skew = parse_clock_skew_secs(resp.headers(), rtt);
            let skew_warn = skew.is_some_and(|s| s.abs() > 15);
            DoctorCheck {
                name: "panel_http_and_clock",
                status: if skew_warn {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                detail: format!(
                    "url={probe_url}, status={}, rtt={}ms, clock_skew={}",
                    resp.status().as_u16(),
                    rtt.as_millis(),
                    skew.map_or_else(|| "unknown".to_owned(), |s| format!("{s:+}s"))
                ),
                advice: skew_warn.then(|| {
                    "Host clock differs from panel Date header by >15s; sync NTP (e.g. `timedatectl set-ntp true`)".to_owned()
                }),
            }
        }
        Err(err) => DoctorCheck {
            name: "panel_http_and_clock",
            status: CheckStatus::Fail,
            detail: format!("unreachable ({probe_url}): {err}"),
            advice: Some("Check DNS, outbound HTTPS firewall rules, and WORKER_URL".to_owned()),
        },
    }
}

async fn check_panel_wss(cfg: &AgentConfig) -> DoctorCheck {
    let Ok(ws_url) = derive_ws_url(
        &cfg.worker_url,
        AGENT_CONFIG_SCHEMA_VERSION,
        &cfg.config_md5,
    ) else {
        return DoctorCheck {
            name: "panel_wss",
            status: CheckStatus::Fail,
            detail: format!("cannot derive WSS URL from {}", cfg.worker_url),
            advice: Some("Verify WORKER_URL starts with https:// or http://".to_owned()),
        };
    };

    let Ok(mut req) = ws_url.into_client_request() else {
        return DoctorCheck {
            name: "panel_wss",
            status: CheckStatus::Fail,
            detail: "failed building WSS handshake request".to_owned(),
            advice: None,
        };
    };
    if let Ok(ua) = HeaderValue::from_str(&cfg.ua) {
        req.headers_mut().insert(USER_AGENT, ua);
    }
    if !cfg.secret.is_empty() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(AGENT_SECRET_HEADER.as_bytes()),
            HeaderValue::from_str(&cfg.secret),
        ) {
            req.headers_mut().insert(name, val);
        }
    }

    match tokio::time::timeout(Duration::from_secs(6), connect_async(req)).await {
        Ok(Ok((mut ws, _))) => {
            let _ = ws.close(None).await;
            DoctorCheck {
                name: "panel_wss",
                status: CheckStatus::Ok,
                detail: "WSS handshake succeeded (HTTP 101)".to_owned(),
                advice: None,
            }
        }
        Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp)))
            if resp.status().as_u16() == 409 =>
        {
            DoctorCheck {
                name: "panel_wss",
                status: CheckStatus::Ok,
                detail:
                    "WSS schedule currently inactive/disabled (HTTP 409; HTTP POST mode active)"
                        .to_owned(),
                advice: None,
            }
        }
        Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp)))
            if resp.status().as_u16() == 401 =>
        {
            DoctorCheck {
                name: "panel_wss",
                status: CheckStatus::Fail,
                detail: "WSS handshake rejected with HTTP 401 Unauthorized".to_owned(),
                advice: Some("Verify SECRET matches the CFSMX panel API_SECRET".to_owned()),
            }
        }
        Ok(Err(err)) => DoctorCheck {
            name: "panel_wss",
            status: CheckStatus::Warn,
            detail: format!("WSS handshake failed (will fall back to HTTP POST): {err}"),
            advice: None,
        },
        Err(_) => DoctorCheck {
            name: "panel_wss",
            status: CheckStatus::Warn,
            detail: "WSS handshake timed out after 6s (will fall back to HTTP POST)".to_owned(),
            advice: None,
        },
    }
}

/// Formats a human-readable diagnostic summary.
#[must_use]
pub fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = format!(
        "cfsmx-agent doctor — v{} ({}) [{}]\nService: {} ({})\n\n",
        report.version, report.commit, report.target, report.service_name, report.service_manager
    );
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Ok => "[OK]  ",
            CheckStatus::Warn => "[WARN]",
            CheckStatus::Fail => "[FAIL]",
        };
        let _ = writeln!(out, "{badge} {}: {}", check.name, check.detail);
        if let Some(advice) = &check.advice {
            let _ = writeln!(out, "       -> {advice}");
        }
    }
    out
}
