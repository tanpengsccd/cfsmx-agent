//! Cross-platform host metrics collector backed by `sysinfo` and platform extensions.

use std::collections::HashSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cfsmx_protocol::{DiskIoStats, MetricSample};
use sysinfo::{Disks, Networks, System};

use crate::disk_io::DiskIoTracker;
use crate::net_conn::collect_socket_counts;
use crate::probe::{to_loss_metric, to_ping_metric, ProbeConfig, ProbeSnapshot};

/// Cumulative network interface byte counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetBytes {
    /// Cumulative received bytes across selected interfaces.
    pub rx: u64,
    /// Cumulative transmitted bytes across selected interfaces.
    pub tx: u64,
    /// Sorted comma-separated names of included interfaces.
    pub fingerprint: String,
}

/// Raw host snapshot collected before merging probes and monthly traffic totals.
#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub timestamp_ms: i64,
    pub cpu: f64,
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub disk_total_mb: u64,
    pub disk_used_mb: u64,
    pub disk_io: DiskIoStats,
    pub load_avg: String,
    pub boot_time_ms: u64,
    pub net_bytes: NetBytes,
    pub net_in_speed: u64,
    pub net_out_speed: u64,
    pub os: String,
    pub arch: String,
    pub kernel_version: String,
    pub cpu_info: String,
    pub cpu_cores: u32,
    pub processes: u32,
    pub tcp_conn: u32,
    pub udp_conn: u32,
}

/// Trait abstraction for host metrics collection (allows deterministic testing).
pub trait MetricsCollector: Send {
    /// Collects a fresh host snapshot filtering interfaces by `interface_filter`.
    fn collect_host(&mut self, interface_filter: &str) -> HostSnapshot;
}

/// Real cross-platform collector using `sysinfo`, `/proc/diskstats`, and socket tables.
#[derive(Debug)]
pub struct SysinfoCollector {
    system: System,
    disks: Disks,
    networks: Networks,
    disk_io: DiskIoTracker,
    prev_net: Option<(NetBytes, Instant)>,
}

impl Default for SysinfoCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl SysinfoCollector {
    /// Initializes `sysinfo` structures and captures an initial baseline.
    #[must_use]
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_cpu_usage();
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let mut disk_io = DiskIoTracker::new();
        let _ = disk_io.sample();
        Self {
            system,
            disks,
            networks,
            disk_io,
            prev_net: None,
        }
    }

    /// Reads cumulative RX/TX bytes across selected interfaces.
    pub fn read_net_bytes(&mut self, interface_filter: &str) -> NetBytes {
        self.networks.refresh(true);
        let filter: HashSet<&str> = interface_filter
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut names = Vec::new();
        for (name, data) in &self.networks {
            let include = if filter.is_empty() {
                !is_virtual_interface(name)
            } else {
                filter.contains(name.as_str())
            };
            if include {
                rx = rx.saturating_add(data.total_received());
                tx = tx.saturating_add(data.total_transmitted());
                names.push(name.clone());
            }
        }
        names.sort_unstable();
        NetBytes {
            rx,
            tx,
            fingerprint: names.join(","),
        }
    }
}

impl MetricsCollector for SysinfoCollector {
    fn collect_host(&mut self, interface_filter: &str) -> HostSnapshot {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.system
            .refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        self.disks.refresh(true);

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);

        let cpu = f64::from(self.system.global_cpu_usage()).clamp(0.0, 100.0);
        let ram_total_mb = self.system.total_memory() / (1024 * 1024);
        let ram_used_mb = self.system.used_memory() / (1024 * 1024);
        let swap_total_mb = self.system.total_swap() / (1024 * 1024);
        let swap_used_mb = self.system.used_swap() / (1024 * 1024);

        let (disk_total_mb, disk_used_mb) = summarize_disks(&self.disks);
        let disk_io = self.disk_io.sample();

        let load = System::load_average();
        let load_avg = format!("{:.2} {:.2} {:.2}", load.one, load.five, load.fifteen);
        let boot_time_ms = System::boot_time().saturating_mul(1000);

        let net_bytes = self.read_net_bytes(interface_filter);
        let now_instant = Instant::now();
        let (net_in_speed, net_out_speed) = if let Some((prev, prev_at)) = &self.prev_net {
            let elapsed = now_instant
                .saturating_duration_since(*prev_at)
                .as_secs_f64();
            if elapsed > 0.0 && prev.fingerprint == net_bytes.fingerprint {
                let rx_delta = net_bytes.rx.saturating_sub(prev.rx);
                let tx_delta = net_bytes.tx.saturating_sub(prev.tx);
                (
                    ((rx_delta as f64) / elapsed).round() as u64,
                    ((tx_delta as f64) / elapsed).round() as u64,
                )
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        self.prev_net = Some((net_bytes.clone(), now_instant));

        let os = System::long_os_version()
            .or_else(System::name)
            .unwrap_or_else(|| std::env::consts::OS.to_owned());
        let kernel_version = System::kernel_version().unwrap_or_default();
        let cpu_cores = self.system.cpus().len() as u32;
        let cpu_info = self
            .system
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| normalized_arch().to_owned());

        let processes = self.system.processes().len() as u32;
        let sockets = collect_socket_counts();

        HostSnapshot {
            timestamp_ms: now_ms,
            cpu: (cpu * 100.0).round() / 100.0,
            ram_total_mb,
            ram_used_mb,
            swap_total_mb,
            swap_used_mb,
            disk_total_mb,
            disk_used_mb,
            disk_io,
            load_avg,
            boot_time_ms,
            net_bytes,
            net_in_speed,
            net_out_speed,
            os,
            arch: normalized_arch().to_owned(),
            kernel_version,
            cpu_info,
            cpu_cores,
            processes,
            tcp_conn: sockets.tcp,
            udp_conn: sockets.udp,
        }
    }
}

impl HostSnapshot {
    /// Assembles a protocol-ready [`MetricSample`] combining host stats, monthly traffic, GPU, and probes.
    #[must_use]
    pub fn into_metric_sample(
        self,
        monthly_rx: u64,
        monthly_tx: u64,
        gpu_info: String,
        probe_cfg: &ProbeConfig,
        probes: &ProbeSnapshot,
    ) -> MetricSample {
        self.into_sample_with_monthly(Some((monthly_rx, monthly_tx)), gpu_info, probe_cfg, probes)
    }

    /// 将本次采样与已确认的月累计组合，旧账未读回时只标记月账未知。
    #[must_use]
    pub fn into_sample_with_monthly(
        self,
        monthly: Option<(u64, u64)>,
        gpu_info: String,
        probe_cfg: &ProbeConfig,
        probes: &ProbeSnapshot,
    ) -> MetricSample {
        let (monthly_rx, monthly_tx) = monthly.unwrap_or_default();
        let ipv4 = if probes.ipv4.is_empty() {
            "0".to_owned()
        } else {
            probes.ipv4.clone()
        };
        let ipv6 = if probes.ipv6.is_empty() {
            "0".to_owned()
        } else {
            probes.ipv6.clone()
        };

        MetricSample {
            timestamp: self.timestamp_ms,
            cpu: self.cpu,
            scope: "machine".to_owned(),
            ram_total: self.ram_total_mb,
            ram_used: self.ram_used_mb,
            swap_total: self.swap_total_mb,
            swap_used: self.swap_used_mb,
            disk_total: self.disk_total_mb,
            disk_used: self.disk_used_mb,
            disk: self.disk_io,
            load_avg: self.load_avg,
            boot_time: self.boot_time_ms.to_string(),
            net_rx: self.net_bytes.rx,
            net_tx: self.net_bytes.tx,
            net_rx_monthly: monthly_rx,
            net_tx_monthly: monthly_tx,
            net_monthly_unavailable: monthly.is_none(),
            net_in_speed: self.net_in_speed,
            net_out_speed: self.net_out_speed,
            os: self.os,
            arch: self.arch,
            kernel_version: self.kernel_version,
            cpu_info: self.cpu_info,
            cpu_cores: self.cpu_cores,
            gpu_info,
            processes: self.processes,
            tcp_conn: self.tcp_conn,
            udp_conn: self.udp_conn,
            ip_v4: ipv4,
            ip_v6: ipv6,
            ping_ct: to_ping_metric(&probe_cfg.ct, probes.ct),
            ping_cu: to_ping_metric(&probe_cfg.cu, probes.cu),
            ping_cm: to_ping_metric(&probe_cfg.cm, probes.cm),
            ping_bd: to_ping_metric(&probe_cfg.bd, probes.bd),
            ping_node_1: to_ping_metric(&probe_cfg.node_1, probes.node_1),
            ping_node_2: to_ping_metric(&probe_cfg.node_2, probes.node_2),
            ping_node_3: to_ping_metric(&probe_cfg.node_3, probes.node_3),
            ping_node_4: to_ping_metric(&probe_cfg.node_4, probes.node_4),
            loss_ct: to_loss_metric(&probe_cfg.ct, probes.ct),
            loss_cu: to_loss_metric(&probe_cfg.cu, probes.cu),
            loss_cm: to_loss_metric(&probe_cfg.cm, probes.cm),
            loss_bd: to_loss_metric(&probe_cfg.bd, probes.bd),
            loss_node_1: to_loss_metric(&probe_cfg.node_1, probes.node_1),
            loss_node_2: to_loss_metric(&probe_cfg.node_2, probes.node_2),
            loss_node_3: to_loss_metric(&probe_cfg.node_3, probes.node_3),
            loss_node_4: to_loss_metric(&probe_cfg.node_4, probes.node_4),
        }
    }
}

fn summarize_disks(disks: &Disks) -> (u64, u64) {
    let mut seen_devices = HashSet::new();
    let mut total_bytes = 0u64;
    let mut used_bytes = 0u64;
    for disk in disks {
        let fs = disk.file_system().to_string_lossy().to_ascii_lowercase();
        if matches!(
            fs.as_str(),
            "tmpfs" | "devtmpfs" | "overlay" | "squashfs" | "proc" | "sysfs" | "autofs" | "devfs"
        ) {
            continue;
        }
        let dev_key = disk.name().to_string_lossy().into_owned();
        if !dev_key.is_empty() && !seen_devices.insert(dev_key) {
            continue;
        }
        let total = disk.total_space();
        let avail = disk.available_space();
        total_bytes = total_bytes.saturating_add(total);
        used_bytes = used_bytes.saturating_add(total.saturating_sub(avail));
    }
    (total_bytes / (1024 * 1024), used_bytes / (1024 * 1024))
}

/// Returns true if a network interface name represents a virtual, loopback, or container device.
#[must_use]
pub fn is_virtual_interface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "docker",
        "veth",
        "br-",
        "virbr",
        "tun",
        "tap",
        "utun",
        "wg",
        "tailscale",
        "cni",
        "flannel",
        "podman",
        "kube",
        "awdl",
        "llw",
        "bridge",
        "anpi",
        "ap1",
        "gif",
        "stf",
    ];
    let lower = name.trim().to_ascii_lowercase();
    if lower == "lo" || lower == "lo0" || lower.starts_with("loopback") {
        return true;
    }
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Maps Rust `std::env::consts::ARCH` to Go/CFSMX-compatible architecture naming.
#[must_use]
pub fn normalized_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armv7",
        "x86" => "386",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_interfaces_correctly() {
        assert!(is_virtual_interface("lo"));
        assert!(is_virtual_interface("lo0"));
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("veth12345"));
        assert!(is_virtual_interface("utun3"));
        assert!(is_virtual_interface("tailscale0"));
        assert!(!is_virtual_interface("eth0"));
        assert!(!is_virtual_interface("ens3"));
        assert!(!is_virtual_interface("en0"));
    }
}
