//! Latency/packet-loss probes (TCP & ICMP with optional source IP binding) and public IP discovery.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use cfsmx_protocol::{PingMode, ProbeMetric};
use tokio::net::{lookup_host, TcpSocket};
use tokio::process::Command;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_MEDIAN_WINDOW: Duration = Duration::from_secs(120);
const PROBE_WINDOW_CAPACITY: usize = 6;
const PUBLIC_IP_TTL: Duration = Duration::from_secs(300);

const IPV4_ENDPOINTS: &[&str] = &[
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://checkip.amazonaws.com",
];
const IPV6_ENDPOINTS: &[&str] = &["https://api6.ipify.org", "https://ipv6.icanhazip.com"];

/// Single probe attempt result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeResult {
    /// Measured RTT in milliseconds (`-1` when failed).
    pub rtt_ms: i64,
    /// Computed loss percentage (`0..=100`).
    pub loss: i64,
    /// Whether the probe succeeded.
    pub ok: bool,
}

/// Aggregated snapshot of public IPs and all 8 probe targets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeSnapshot {
    /// Discovered public IPv4 (or empty).
    pub ipv4: String,
    /// Discovered public IPv6 (or empty).
    pub ipv6: String,
    pub ct: ProbeResult,
    pub cu: ProbeResult,
    pub cm: ProbeResult,
    pub bd: ProbeResult,
    pub node_1: ProbeResult,
    pub node_2: ProbeResult,
    pub node_3: ProbeResult,
    pub node_4: ProbeResult,
}

/// Active probe target configuration derived from `AgentConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeConfig {
    pub ping_mode: PingMode,
    pub ping_source: String,
    pub ct: String,
    pub cu: String,
    pub cm: String,
    pub bd: String,
    pub node_1: String,
    pub node_2: String,
    pub node_3: String,
    pub node_4: String,
}

/// Rolling median + packet loss window matching CFSMX `rollingProbeHistory`.
#[derive(Debug, Default)]
pub struct RollingProbeWindow {
    target: String,
    samples: VecDeque<(Instant, ProbeResult)>,
}

impl RollingProbeWindow {
    /// Appends a fresh probe result, resetting history if the target changed.
    pub fn record(&mut self, now: Instant, target: &str, result: ProbeResult) {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            self.target.clear();
            self.samples.clear();
            return;
        }
        if self.target != trimmed {
            trimmed.clone_into(&mut self.target);
            self.samples.clear();
        }
        self.samples.push_back((now, result));
        while self.samples.len() > PROBE_WINDOW_CAPACITY {
            self.samples.pop_front();
        }
    }

    /// Computes median RTT and loss percentage over the active window.
    #[must_use]
    pub fn snapshot(&self, now: Instant) -> ProbeResult {
        if self.samples.is_empty() {
            return ProbeResult::default();
        }
        let mut rtts = Vec::with_capacity(self.samples.len());
        let mut lost = 0usize;
        for (at, sample) in &self.samples {
            if !sample.ok {
                lost += 1;
                continue;
            }
            if now.saturating_duration_since(*at) <= PROBE_MEDIAN_WINDOW && sample.rtt_ms >= 0 {
                rtts.push(sample.rtt_ms);
            }
        }
        let loss = ((lost * 100) / self.samples.len()) as i64;
        if rtts.is_empty() {
            return ProbeResult {
                rtt_ms: -1,
                loss,
                ok: false,
            };
        }
        rtts.sort_unstable();
        let median = rtts[rtts.len() / 2];
        ProbeResult {
            rtt_ms: median,
            loss,
            ok: true,
        }
    }
}

/// Converts a configured target and probe result into CFSMX's tri-state RTT metric.
#[must_use]
pub fn to_ping_metric(target: &str, result: ProbeResult) -> ProbeMetric {
    if target.trim().is_empty() {
        return ProbeMetric::Disabled;
    }
    if !result.ok || result.rtt_ms < 0 {
        return ProbeMetric::Missing;
    }
    ProbeMetric::Value(result.rtt_ms)
}

/// Converts a configured target and probe result into CFSMX's tri-state packet-loss metric.
#[must_use]
pub fn to_loss_metric(target: &str, result: ProbeResult) -> ProbeMetric {
    if target.trim().is_empty() {
        return ProbeMetric::Disabled;
    }
    if result.loss < 0 {
        return ProbeMetric::Value(100);
    }
    ProbeMetric::Value(result.loss.clamp(0, 100))
}

/// Non-blocking TTL cache for public IPv4/IPv6 discovery.
#[derive(Debug)]
pub struct PublicIpCache {
    client: reqwest::Client,
    ipv4: String,
    ipv6: String,
    last_refresh: Option<Instant>,
}

impl PublicIpCache {
    /// Creates a new public IP cache with a short-timeout HTTP client.
    #[must_use]
    pub fn new(user_agent: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent(user_agent)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            ipv4: String::new(),
            ipv6: String::new(),
            last_refresh: None,
        }
    }

    /// Refreshes public IPv4/IPv6 if cache expired; returns cached pair `(ipv4, ipv6)`.
    pub async fn get_or_refresh(&mut self) -> (String, String) {
        let should_refresh = self
            .last_refresh
            .is_none_or(|t| t.elapsed() >= PUBLIC_IP_TTL);
        if should_refresh {
            let (v4, v6) = tokio::join!(
                fetch_first_ip(&self.client, IPV4_ENDPOINTS, false),
                fetch_first_ip(&self.client, IPV6_ENDPOINTS, true)
            );
            if let Some(ip) = v4 {
                self.ipv4 = ip;
            }
            if let Some(ip) = v6 {
                self.ipv6 = ip;
            }
            self.last_refresh = Some(Instant::now());
        }
        (self.ipv4.clone(), self.ipv6.clone())
    }
}

async fn fetch_first_ip(
    client: &reqwest::Client,
    urls: &[&str],
    expect_v6: bool,
) -> Option<String> {
    for &endpoint in urls {
        let Ok(resp) = client.get(endpoint).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(text) = resp.text().await else {
            continue;
        };
        let candidate = text.trim();
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            if ip.is_ipv6() == expect_v6 {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// Runs concurrent latency/loss probes across all 8 CFSMX probe slots.
#[derive(Debug, Default)]
pub struct TargetProber {
    ct: RollingProbeWindow,
    cu: RollingProbeWindow,
    cm: RollingProbeWindow,
    bd: RollingProbeWindow,
    node_1: RollingProbeWindow,
    node_2: RollingProbeWindow,
    node_3: RollingProbeWindow,
    node_4: RollingProbeWindow,
}

impl TargetProber {
    /// Creates an empty prober.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Probes all configured targets concurrently and updates rolling windows.
    pub async fn probe_all(
        &mut self,
        cfg: &ProbeConfig,
        ipv4: String,
        ipv6: String,
    ) -> ProbeSnapshot {
        let src: Option<IpAddr> = cfg.ping_source.trim().parse().ok();
        let mode = cfg.ping_mode;
        let (r_ct, r_cu, r_cm, r_bd, r_n1, r_n2, r_n3, r_n4) = tokio::join!(
            probe_once(&cfg.ct, mode, src),
            probe_once(&cfg.cu, mode, src),
            probe_once(&cfg.cm, mode, src),
            probe_once(&cfg.bd, mode, src),
            probe_once(&cfg.node_1, mode, src),
            probe_once(&cfg.node_2, mode, src),
            probe_once(&cfg.node_3, mode, src),
            probe_once(&cfg.node_4, mode, src),
        );
        let now = Instant::now();
        self.ct.record(now, &cfg.ct, r_ct);
        self.cu.record(now, &cfg.cu, r_cu);
        self.cm.record(now, &cfg.cm, r_cm);
        self.bd.record(now, &cfg.bd, r_bd);
        self.node_1.record(now, &cfg.node_1, r_n1);
        self.node_2.record(now, &cfg.node_2, r_n2);
        self.node_3.record(now, &cfg.node_3, r_n3);
        self.node_4.record(now, &cfg.node_4, r_n4);

        ProbeSnapshot {
            ipv4,
            ipv6,
            ct: self.ct.snapshot(now),
            cu: self.cu.snapshot(now),
            cm: self.cm.snapshot(now),
            bd: self.bd.snapshot(now),
            node_1: self.node_1.snapshot(now),
            node_2: self.node_2.snapshot(now),
            node_3: self.node_3.snapshot(now),
            node_4: self.node_4.snapshot(now),
        }
    }
}

/// Probes a single target using TCP connect or ICMP echo (with graceful fallback if ICMP fails).
pub async fn probe_once(target: &str, mode: PingMode, source: Option<IpAddr>) -> ProbeResult {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return ProbeResult::default();
    }
    match mode {
        PingMode::Tcp => probe_tcp(trimmed, source).await,
        PingMode::Icmp => {
            let icmp = probe_icmp(trimmed, source).await;
            if icmp.ok {
                icmp
            } else {
                // Non-root or sandboxed environments where ICMP is blocked: fall back to TCP probe if port specified
                if has_explicit_port(trimmed) {
                    probe_tcp(trimmed, source).await
                } else {
                    icmp
                }
            }
        }
    }
}

fn has_explicit_port(target: &str) -> bool {
    if let Some(rest) = target.strip_prefix('[') {
        return rest.split_once("]:").is_some();
    }
    target.matches(':').count() == 1
}

fn split_host_port(target: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            let port = port_str.parse::<u16>().unwrap_or(default_port);
            return (host.to_owned(), port);
        }
        return (rest.trim_end_matches(']').to_owned(), default_port);
    }
    if target.matches(':').count() == 1 {
        if let Some((host, port_str)) = target.split_once(':') {
            let port = port_str.parse::<u16>().unwrap_or(default_port);
            return (host.to_owned(), port);
        }
    }
    (target.to_owned(), default_port)
}

async fn probe_tcp(target: &str, source: Option<IpAddr>) -> ProbeResult {
    let (host, port) = split_host_port(target, 80);
    let Ok(Ok(addrs)) =
        tokio::time::timeout(PROBE_TIMEOUT, lookup_host((host.as_str(), port))).await
    else {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    };

    let mut chosen: Option<SocketAddr> = None;
    for addr in addrs {
        if let Some(src) = source {
            if src.is_ipv4() == addr.is_ipv4() {
                chosen = Some(addr);
                break;
            }
        } else {
            chosen = Some(addr);
            break;
        }
    }
    let Some(remote) = chosen else {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    };

    let socket = match remote {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    };
    let Ok(socket) = socket else {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    };
    if let Some(src) = source {
        let _ = socket.bind(SocketAddr::new(src, 0));
    }

    let started = Instant::now();
    match tokio::time::timeout(PROBE_TIMEOUT, socket.connect(remote)).await {
        Ok(Ok(_stream)) => ProbeResult {
            rtt_ms: started.elapsed().as_millis() as i64,
            loss: 0,
            ok: true,
        },
        _ => ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        },
    }
}

async fn probe_icmp(target: &str, source: Option<IpAddr>) -> ProbeResult {
    let (host, _) = split_host_port(target, 80);
    let mut cmd = Command::new("ping");
    cmd.kill_on_drop(true);
    #[cfg(target_os = "windows")]
    {
        cmd.args(["-n", "1", "-w", "2500"]);
        if let Some(src) = source {
            cmd.args(["-S", &src.to_string()]);
        }
        cmd.arg(&host);
    }
    #[cfg(target_os = "macos")]
    {
        cmd.args(["-c", "1", "-W", "2500"]);
        if let Some(src) = source {
            cmd.args(["-S", &src.to_string()]);
        }
        cmd.arg(&host);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        cmd.args(["-c", "1", "-W", "2"]);
        if let Some(src) = source {
            cmd.args(["-I", &src.to_string()]);
        }
        cmd.arg(&host);
    }

    let started = Instant::now();
    let Ok(Ok(output)) = tokio::time::timeout(PROBE_TIMEOUT, cmd.output()).await else {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    };
    if !output.status.success() {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let rtt_ms =
        parse_ping_time_ms(&stdout).unwrap_or_else(|| started.elapsed().as_millis() as i64);
    ProbeResult {
        rtt_ms,
        loss: 0,
        ok: true,
    }
}

fn parse_ping_time_ms(output: &str) -> Option<i64> {
    for token in output.split_whitespace() {
        if let Some(val) = token
            .strip_prefix("time=")
            .or_else(|| token.strip_prefix("time<"))
        {
            let cleaned = val.trim_end_matches("ms");
            if let Ok(parsed) = cleaned.parse::<f64>() {
                return Some(parsed.round() as i64);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_probe_window_computes_median_and_loss() {
        let mut win = RollingProbeWindow::default();
        let now = Instant::now();
        win.record(
            now,
            "203.0.113.1:80",
            ProbeResult {
                rtt_ms: 10,
                loss: 0,
                ok: true,
            },
        );
        win.record(
            now,
            "203.0.113.1:80",
            ProbeResult {
                rtt_ms: 50,
                loss: 0,
                ok: true,
            },
        );
        win.record(
            now,
            "203.0.113.1:80",
            ProbeResult {
                rtt_ms: 20,
                loss: 0,
                ok: true,
            },
        );
        win.record(
            now,
            "203.0.113.1:80",
            ProbeResult {
                rtt_ms: -1,
                loss: 100,
                ok: false,
            },
        );
        let snap = win.snapshot(now);
        assert!(snap.ok);
        assert_eq!(snap.rtt_ms, 20);
        assert_eq!(snap.loss, 25);
    }

    #[test]
    fn parses_ping_output_time() {
        assert_eq!(
            parse_ping_time_ms("64 bytes from 203.0.113.1: icmp_seq=1 ttl=56 time=14.6 ms"),
            Some(15)
        );
        assert_eq!(
            parse_ping_time_ms("Reply from 203.0.113.1: bytes=32 time<1ms TTL=64"),
            Some(1)
        );
    }
}
