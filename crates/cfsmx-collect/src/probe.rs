//! Latency/packet-loss probes (TCP & ICMP with optional source IP binding) and public IP discovery.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use cfsmx_protocol::{
    normalize_ping_timeout_ms, PingMode, ProbeMetric, DEFAULT_PING_TIMEOUT_MS, MAX_PING_TIMEOUT_MS,
    MIN_PING_TIMEOUT_MS,
};
use tokio::net::{lookup_host, TcpSocket};
use tokio::process::Command;

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(DEFAULT_PING_TIMEOUT_MS as u64);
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    pub ping_mode: PingMode,
    /// Per-probe latency timeout in milliseconds (`1000..=10000`).
    pub ping_timeout_ms: u32,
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

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            ping_mode: PingMode::default(),
            ping_timeout_ms: DEFAULT_PING_TIMEOUT_MS,
            ping_source: String::new(),
            ct: String::new(),
            cu: String::new(),
            cm: String::new(),
            bd: String::new(),
            node_1: String::new(),
            node_2: String::new(),
            node_3: String::new(),
            node_4: String::new(),
        }
    }
}

impl ProbeConfig {
    /// Returns the clamped per-probe timeout duration in `[1000ms, 10000ms]`.
    #[must_use]
    pub const fn effective_timeout(&self) -> Duration {
        Duration::from_millis(normalize_ping_timeout_ms(self.ping_timeout_ms) as u64)
    }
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
        let timeout = cfg.effective_timeout();
        let (r_ct, r_cu, r_cm, r_bd, r_n1, r_n2, r_n3, r_n4) = tokio::join!(
            probe_once_with_timeout(&cfg.ct, mode, src, timeout),
            probe_once_with_timeout(&cfg.cu, mode, src, timeout),
            probe_once_with_timeout(&cfg.cm, mode, src, timeout),
            probe_once_with_timeout(&cfg.bd, mode, src, timeout),
            probe_once_with_timeout(&cfg.node_1, mode, src, timeout),
            probe_once_with_timeout(&cfg.node_2, mode, src, timeout),
            probe_once_with_timeout(&cfg.node_3, mode, src, timeout),
            probe_once_with_timeout(&cfg.node_4, mode, src, timeout),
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

/// Probes a single target using the default timeout (`3000ms`).
pub async fn probe_once(target: &str, mode: PingMode, source: Option<IpAddr>) -> ProbeResult {
    probe_once_with_timeout(target, mode, source, DEFAULT_PROBE_TIMEOUT).await
}

/// Probes a single target using TCP connect or ICMP echo bounded by `timeout`.
pub async fn probe_once_with_timeout(
    target: &str,
    mode: PingMode,
    source: Option<IpAddr>,
    timeout: Duration,
) -> ProbeResult {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return ProbeResult::default();
    }
    let clamped = Duration::from_millis(timeout.as_millis().clamp(
        u128::from(MIN_PING_TIMEOUT_MS),
        u128::from(MAX_PING_TIMEOUT_MS),
    ) as u64);
    match mode {
        PingMode::Tcp => probe_tcp(trimmed, source, clamped).await,
        PingMode::Icmp => {
            let deadline = Instant::now() + clamped;
            let icmp = probe_icmp(trimmed, source, clamped).await;
            if icmp.ok {
                icmp
            } else if has_explicit_port(trimmed) {
                // Non-root or sandboxed environments where ICMP is blocked: fall back to TCP probe within remaining budget.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining >= Duration::from_millis(200) {
                    probe_tcp(trimmed, source, remaining).await
                } else {
                    icmp
                }
            } else {
                icmp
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

async fn probe_tcp(target: &str, source: Option<IpAddr>, timeout: Duration) -> ProbeResult {
    let (host, port) = split_host_port(target, 80);
    let deadline = Instant::now() + timeout;
    let Ok(Ok(addrs)) = tokio::time::timeout(timeout, lookup_host((host.as_str(), port))).await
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

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return ProbeResult {
            rtt_ms: -1,
            loss: 100,
            ok: false,
        };
    }

    let started = Instant::now();
    match tokio::time::timeout(remaining, socket.connect(remote)).await {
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

#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn icmp_timeout_ms_arg(timeout: Duration) -> String {
    let ms = timeout.as_millis().clamp(
        u128::from(MIN_PING_TIMEOUT_MS),
        u128::from(MAX_PING_TIMEOUT_MS),
    ) as u64;
    ms.to_string()
}

#[cfg_attr(any(target_os = "windows", target_os = "macos"), allow(dead_code))]
fn icmp_timeout_secs_arg(timeout: Duration) -> String {
    let ms = timeout.as_millis().clamp(
        u128::from(MIN_PING_TIMEOUT_MS),
        u128::from(MAX_PING_TIMEOUT_MS),
    ) as u64;
    ms.div_ceil(1_000).max(1).to_string()
}

async fn probe_icmp(target: &str, source: Option<IpAddr>, timeout: Duration) -> ProbeResult {
    let (host, _) = split_host_port(target, 80);
    let mut cmd = Command::new("ping");
    cmd.kill_on_drop(true);
    #[cfg(target_os = "windows")]
    {
        let timeout_ms = icmp_timeout_ms_arg(timeout);
        cmd.args(["-n", "1", "-w", &timeout_ms]);
        if let Some(src) = source {
            cmd.args(["-S", &src.to_string()]);
        }
        cmd.arg(&host);
    }
    #[cfg(target_os = "macos")]
    {
        let timeout_ms = icmp_timeout_ms_arg(timeout);
        cmd.args(["-c", "1", "-W", &timeout_ms]);
        if let Some(src) = source {
            cmd.args(["-S", &src.to_string()]);
        }
        cmd.arg(&host);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let timeout_secs = icmp_timeout_secs_arg(timeout);
        cmd.args(["-c", "1", "-W", &timeout_secs]);
        if let Some(src) = source {
            cmd.args(["-I", &src.to_string()]);
        }
        cmd.arg(&host);
    }

    let started = Instant::now();
    let Ok(Ok(output)) = tokio::time::timeout(timeout, cmd.output()).await else {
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

    #[test]
    fn probe_config_clamps_timeout_and_formats_icmp_args() {
        let def = ProbeConfig::default();
        assert_eq!(def.effective_timeout(), Duration::from_millis(3_000));

        let low = ProbeConfig {
            ping_timeout_ms: 100,
            ..ProbeConfig::default()
        };
        assert_eq!(low.effective_timeout(), Duration::from_millis(1_000));

        let custom = ProbeConfig {
            ping_timeout_ms: 4_500,
            ..ProbeConfig::default()
        };
        assert_eq!(custom.effective_timeout(), Duration::from_millis(4_500));
        assert_eq!(icmp_timeout_ms_arg(custom.effective_timeout()), "4500");
        assert_eq!(icmp_timeout_secs_arg(custom.effective_timeout()), "5");

        let high = ProbeConfig {
            ping_timeout_ms: 30_000,
            ..ProbeConfig::default()
        };
        assert_eq!(high.effective_timeout(), Duration::from_millis(10_000));
    }
}
