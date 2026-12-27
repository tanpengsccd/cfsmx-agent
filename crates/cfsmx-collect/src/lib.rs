//! Cross-platform system metrics, disk I/O, monthly traffic ledger, GPU, and network probes.

pub mod disk_io;
pub mod gpu;
pub mod net_conn;
pub mod probe;
pub mod system;
pub mod traffic;

pub use disk_io::{parse_proc_diskstats, DiskIoCounters, DiskIoTracker};
pub use gpu::{probe_nvidia_gpu, GpuProbeStatus};
pub use net_conn::{collect_socket_counts, SocketCounts};
pub use probe::{
    ProbeConfig, ProbeResult, ProbeSnapshot, PublicIpCache, RollingProbeWindow, TargetProber,
};
pub use system::{
    is_virtual_interface, normalized_arch, HostSnapshot, MetricsCollector, NetBytes,
    SysinfoCollector,
};
pub use traffic::{
    is_within_period_tz_tolerance, normalize_migrated_period_start, parse_legacy_traffic_dat,
    period_start_ts, TrafficError, TrafficLedger, TrafficState, PERIOD_START_TZ_TOLERANCE_SECS,
};
