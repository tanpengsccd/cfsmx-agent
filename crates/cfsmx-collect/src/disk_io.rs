//! Cross-platform disk I/O counter parsing and rate computation.

use std::time::Instant;

use cfsmx_protocol::DiskIoStats;

/// Raw cumulative block-device counters summed across physical disks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskIoCounters {
    /// Cumulative bytes read.
    pub read_bytes: u64,
    /// Cumulative bytes written.
    pub write_bytes: u64,
    /// Cumulative read operations completed.
    pub read_ops: u64,
    /// Cumulative write operations completed.
    pub write_ops: u64,
    /// Cumulative milliseconds spent reading.
    pub read_time_ms: u64,
    /// Cumulative milliseconds spent writing.
    pub write_time_ms: u64,
    /// Cumulative milliseconds spent doing I/O.
    pub io_ticks_ms: u64,
    /// Number of physical devices aggregated.
    pub device_count: usize,
    /// Stable device set fingerprint to avoid spikes when devices change.
    pub fingerprint: String,
}

/// Stateful tracker computing disk throughput, IOPS, await, and utilization between ticks.
#[derive(Debug, Default)]
pub struct DiskIoTracker {
    prev: Option<(DiskIoCounters, Instant)>,
}

impl DiskIoTracker {
    /// Creates an empty disk I/O tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads current platform counters and returns computed delta statistics.
    pub fn sample(&mut self) -> DiskIoStats {
        let now = Instant::now();
        let Some(current) = read_platform_disk_counters() else {
            return DiskIoStats::default();
        };
        let stats = if let Some((prev, prev_at)) = &self.prev {
            let elapsed = now.saturating_duration_since(*prev_at).as_secs_f64();
            compute_disk_io_stats(prev, &current, elapsed)
        } else {
            DiskIoStats::default()
        };
        self.prev = Some((current, now));
        stats
    }
}

/// Computes rate statistics from two snapshots taken `elapsed_secs` apart.
#[must_use]
pub fn compute_disk_io_stats(
    prev: &DiskIoCounters,
    current: &DiskIoCounters,
    elapsed_secs: f64,
) -> DiskIoStats {
    if elapsed_secs <= 0.0
        || prev.device_count == 0
        || current.device_count == 0
        || (!prev.fingerprint.is_empty()
            && !current.fingerprint.is_empty()
            && prev.fingerprint != current.fingerprint)
    {
        return DiskIoStats::default();
    }

    let read_bytes = current.read_bytes.saturating_sub(prev.read_bytes);
    let write_bytes = current.write_bytes.saturating_sub(prev.write_bytes);
    let read_ops = current.read_ops.saturating_sub(prev.read_ops);
    let write_ops = current.write_ops.saturating_sub(prev.write_ops);
    let read_time = current.read_time_ms.saturating_sub(prev.read_time_ms);
    let write_time = current.write_time_ms.saturating_sub(prev.write_time_ms);
    let io_ticks = current.io_ticks_ms.saturating_sub(prev.io_ticks_ms);

    let total_ops = read_ops.saturating_add(write_ops);
    let await_ms = if total_ops > 0 {
        (read_time.saturating_add(write_time)) as f64 / total_ops as f64
    } else {
        0.0
    };
    let util = ((io_ticks as f64) / (elapsed_secs * 1000.0 * current.device_count as f64) * 100.0)
        .clamp(0.0, 100.0);

    DiskIoStats {
        read_bps: ((read_bytes as f64) / elapsed_secs).round() as u64,
        write_bps: ((write_bytes as f64) / elapsed_secs).round() as u64,
        read_iops: round2((read_ops as f64) / elapsed_secs),
        write_iops: round2((write_ops as f64) / elapsed_secs),
        await_ms: round2(await_ms),
        util: round2(util),
    }
}

fn round2(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    (val * 100.0).round() / 100.0
}

/// Parses Linux `/proc/diskstats` text into aggregated physical block-device counters.
#[must_use]
pub fn parse_proc_diskstats(content: &str) -> DiskIoCounters {
    let mut counters = DiskIoCounters::default();
    let mut devices = Vec::new();

    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let dev_name = fields[2];
        if !is_physical_block_device(dev_name) {
            continue;
        }
        let read_ops = fields[3].parse::<u64>().unwrap_or(0);
        let read_sectors = fields[5].parse::<u64>().unwrap_or(0);
        let read_time_ms = fields[6].parse::<u64>().unwrap_or(0);
        let write_ops = fields[7].parse::<u64>().unwrap_or(0);
        let write_sectors = fields[9].parse::<u64>().unwrap_or(0);
        let write_time_ms = fields[10].parse::<u64>().unwrap_or(0);
        let io_ticks_ms = fields[12].parse::<u64>().unwrap_or(0);

        counters.read_ops = counters.read_ops.saturating_add(read_ops);
        counters.read_bytes = counters
            .read_bytes
            .saturating_add(read_sectors.saturating_mul(512));
        counters.read_time_ms = counters.read_time_ms.saturating_add(read_time_ms);
        counters.write_ops = counters.write_ops.saturating_add(write_ops);
        counters.write_bytes = counters
            .write_bytes
            .saturating_add(write_sectors.saturating_mul(512));
        counters.write_time_ms = counters.write_time_ms.saturating_add(write_time_ms);
        counters.io_ticks_ms = counters.io_ticks_ms.saturating_add(io_ticks_ms);
        counters.device_count += 1;
        devices.push(dev_name);
    }

    devices.sort_unstable();
    counters.fingerprint = devices.join(",");
    counters
}

fn is_physical_block_device(name: &str) -> bool {
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("dm-")
        || name.starts_with("md")
        || name.starts_with("sr")
        || name.starts_with("fd")
    {
        return false;
    }
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        // Whole disk is e.g. nvme0n1 or mmcblk0; partitions contain 'p<digits>'
        return !has_partition_suffix_p(name);
    }
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("hd")
        || name.starts_with("xvd")
    {
        return !name.bytes().last().is_some_and(|b| b.is_ascii_digit());
    }
    false
}

fn has_partition_suffix_p(name: &str) -> bool {
    let Some(idx) = name.rfind('p') else {
        return false;
    };
    let rest = &name[idx + 1..];
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(target_os = "linux")]
fn read_platform_disk_counters() -> Option<DiskIoCounters> {
    let content = std::fs::read_to_string("/proc/diskstats").ok()?;
    let parsed = parse_proc_diskstats(&content);
    (parsed.device_count > 0).then_some(parsed)
}

#[cfg(not(target_os = "linux"))]
fn read_platform_disk_counters() -> Option<DiskIoCounters> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_diskstats_and_excludes_partitions_and_loops() {
        let sample_t0 = "\
   7       0 loop0 10 0 20 5 0 0 0 0 0 5 5
   8       0 sda 100 0 2000 50 200 0 4000 100 0 120 150
   8       1 sda1 100 0 2000 50 200 0 4000 100 0 120 150
 259       0 nvme0n1 50 0 1000 20 50 0 1000 30 0 40 50
 259       1 nvme0n1p1 50 0 1000 20 50 0 1000 30 0 40 50
";
        let sample_t1 = "\
   7       0 loop0 20 0 40 10 0 0 0 0 0 10 10
   8       0 sda 120 0 2400 70 230 0 4600 160 0 220 230
   8       1 sda1 120 0 2400 70 230 0 4600 160 0 220 230
 259       0 nvme0n1 70 0 1400 40 70 0 1400 50 0 140 90
 259       1 nvme0n1p1 70 0 1400 40 70 0 1400 50 0 140 90
";
        let c0 = parse_proc_diskstats(sample_t0);
        let c1 = parse_proc_diskstats(sample_t1);
        assert_eq!(c0.device_count, 2);
        assert_eq!(c0.fingerprint, "nvme0n1,sda");

        let stats = compute_disk_io_stats(&c0, &c1, 2.0);
        // Delta read sectors = 400 + 400 = 800 sectors = 409600 bytes over 2s = 204800 B/s
        assert_eq!(stats.read_bps, 204_800);
        // Delta write sectors = 600 + 400 = 1000 sectors = 512000 bytes over 2s = 256000 B/s
        assert_eq!(stats.write_bps, 256_000);
        assert!((stats.read_iops - 20.0).abs() < 0.01);
        assert!((stats.write_iops - 25.0).abs() < 0.01);
        assert!(stats.await_ms > 0.0);
        assert!(stats.util > 0.0 && stats.util <= 100.0);
    }
}
