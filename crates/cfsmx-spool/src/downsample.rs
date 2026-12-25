//! Tiered downsampling reader producing `history` (5-15m) and `daily_rollup` (UTC day) backfill batches.

use std::collections::BTreeMap;

use cfsmx_protocol::{
    BackfillDailyRollup, BackfillHistoryBucket, BackfillPoint, DiskIoStats, MetricSample,
    ProbeMetric,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};

use crate::store::{DiskSpaceProvider, SpoolError, SpoolStore};

const RECENT_HISTORY_WINDOW_DAYS: i64 = 7;

#[derive(Default)]
struct AvgAcc {
    sum: f64,
    count: u64,
}

impl AvgAcc {
    fn add(&mut self, value: f64) {
        if value.is_finite() {
            self.sum += value;
            self.count += 1;
        }
    }

    fn add_probe(&mut self, metric: ProbeMetric) {
        if let Some(v) = metric.as_value() {
            self.add(v as f64);
        }
    }

    fn avg_f64(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            ((self.sum / self.count as f64) * 100.0).round() / 100.0
        }
    }

    fn avg_opt_i64(&self) -> Option<i64> {
        if self.count == 0 {
            None
        } else {
            Some((self.sum / self.count as f64).round() as i64)
        }
    }
}

/// Builds ordered `tier = "history"` backfill batches from shards within the last 7 days
/// that have `bucket_ts > after_bucket_ts`.
///
/// `bucket_seconds` is clamped to `300..=900` (5–15 minutes, default 600s).
pub fn build_history_batches<P: DiskSpaceProvider>(
    store: &SpoolStore<P>,
    now: DateTime<Utc>,
    after_bucket_ts: i64,
    bucket_seconds: u32,
    max_points_per_batch: usize,
) -> Result<Vec<Vec<BackfillPoint>>, SpoolError> {
    let bucket_secs = i64::from(bucket_seconds.clamp(300, 900));
    let bucket_ms = bucket_secs * 1000;
    let cutoff_date = (now - Duration::days(RECENT_HISTORY_WINDOW_DAYS)).date_naive();
    // Never backfill the currently open bucket to preserve bucket completeness/idempotency
    let current_open_bucket = (now.timestamp_millis() / bucket_ms) * bucket_ms;

    let mut buckets: BTreeMap<i64, Vec<MetricSample>> = BTreeMap::new();
    for shard in store.list_shards()? {
        if shard.date < cutoff_date {
            continue;
        }
        for sample in store.read_shard_resilient(&shard)? {
            if sample.timestamp <= 0 {
                continue;
            }
            let bucket_ts = (sample.timestamp / bucket_ms) * bucket_ms;
            if bucket_ts <= after_bucket_ts || bucket_ts >= current_open_bucket {
                continue;
            }
            buckets.entry(bucket_ts).or_default().push(sample);
        }
    }

    let points: Vec<BackfillPoint> = buckets
        .into_iter()
        .map(|(bucket_ts, samples)| {
            BackfillPoint::History(aggregate_history_bucket(bucket_ts, &samples))
        })
        .collect();

    Ok(chunk_points(points, max_points_per_batch.max(1)))
}

/// Builds ordered `tier = "daily_rollup"` backfill batches from shards older than 7 days
/// (up to `max_age_days`) that have `bucket_ts > after_bucket_ts`.
pub fn build_daily_rollup_batches<P: DiskSpaceProvider>(
    store: &SpoolStore<P>,
    now: DateTime<Utc>,
    after_bucket_ts: i64,
    max_points_per_batch: usize,
) -> Result<Vec<Vec<BackfillPoint>>, SpoolError> {
    let recent_cutoff = (now - Duration::days(RECENT_HISTORY_WINDOW_DAYS)).date_naive();
    let mut points = Vec::new();

    for shard in store.list_shards()? {
        if shard.date >= recent_cutoff {
            continue;
        }
        let bucket_ts = date_start_ms(shard.date);
        if bucket_ts <= after_bucket_ts {
            continue;
        }
        let samples = store.read_shard_resilient(&shard)?;
        if samples.is_empty() {
            continue;
        }
        points.push(BackfillPoint::DailyRollup(aggregate_daily_rollup(
            shard.date, bucket_ts, &samples,
        )));
    }

    Ok(chunk_points(points, max_points_per_batch.max(1)))
}

fn date_start_ms(date: NaiveDate) -> i64 {
    date.and_hms_opt(0, 0, 0)
        .map_or(0, |dt| dt.and_utc().timestamp_millis())
}

fn chunk_points(points: Vec<BackfillPoint>, chunk_size: usize) -> Vec<Vec<BackfillPoint>> {
    if points.is_empty() {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut current = Vec::with_capacity(chunk_size);
    for point in points {
        current.push(point);
        if current.len() >= chunk_size {
            result.push(std::mem::replace(
                &mut current,
                Vec::with_capacity(chunk_size),
            ));
        }
    }
    if !current.is_empty() {
        result.push(current);
    }
    result
}

fn aggregate_history_bucket(bucket_ts: i64, samples: &[MetricSample]) -> BackfillHistoryBucket {
    let mut cpu_avg = AvgAcc::default();
    let mut cpu_max = 0.0f64;
    let mut ram_used_avg = AvgAcc::default();
    let mut swap_used_avg = AvgAcc::default();
    let mut disk_max = DiskIoStats::default();
    let mut net_in_max = 0u64;
    let mut net_out_max = 0u64;
    let mut proc_max = 0u32;
    let mut tcp_max = 0u32;
    let mut udp_max = 0u32;

    let mut p_ct = AvgAcc::default();
    let mut p_cu = AvgAcc::default();
    let mut p_cm = AvgAcc::default();
    let mut p_bd = AvgAcc::default();
    let mut p_n1 = AvgAcc::default();
    let mut p_n2 = AvgAcc::default();
    let mut p_n3 = AvgAcc::default();
    let mut p_n4 = AvgAcc::default();

    let mut l_ct = AvgAcc::default();
    let mut l_cu = AvgAcc::default();
    let mut l_cm = AvgAcc::default();
    let mut l_bd = AvgAcc::default();
    let mut l_n1 = AvgAcc::default();
    let mut l_n2 = AvgAcc::default();
    let mut l_n3 = AvgAcc::default();
    let mut l_n4 = AvgAcc::default();

    let mut last = samples.first();
    for s in samples {
        last = Some(s);
        cpu_avg.add(s.cpu);
        if s.cpu > cpu_max {
            cpu_max = s.cpu;
        }
        ram_used_avg.add(s.ram_used as f64);
        swap_used_avg.add(s.swap_used as f64);

        disk_max.read_bps = disk_max.read_bps.max(s.disk.read_bps);
        disk_max.write_bps = disk_max.write_bps.max(s.disk.write_bps);
        disk_max.read_iops = disk_max.read_iops.max(s.disk.read_iops);
        disk_max.write_iops = disk_max.write_iops.max(s.disk.write_iops);
        disk_max.await_ms = disk_max.await_ms.max(s.disk.await_ms);
        disk_max.util = disk_max.util.max(s.disk.util);

        net_in_max = net_in_max.max(s.net_in_speed);
        net_out_max = net_out_max.max(s.net_out_speed);
        proc_max = proc_max.max(s.processes);
        tcp_max = tcp_max.max(s.tcp_conn);
        udp_max = udp_max.max(s.udp_conn);

        p_ct.add_probe(s.ping_ct);
        p_cu.add_probe(s.ping_cu);
        p_cm.add_probe(s.ping_cm);
        p_bd.add_probe(s.ping_bd);
        p_n1.add_probe(s.ping_node_1);
        p_n2.add_probe(s.ping_node_2);
        p_n3.add_probe(s.ping_node_3);
        p_n4.add_probe(s.ping_node_4);

        l_ct.add_probe(s.loss_ct);
        l_cu.add_probe(s.loss_cu);
        l_cm.add_probe(s.loss_cm);
        l_bd.add_probe(s.loss_bd);
        l_n1.add_probe(s.loss_node_1);
        l_n2.add_probe(s.loss_node_2);
        l_n3.add_probe(s.loss_node_3);
        l_n4.add_probe(s.loss_node_4);
    }

    let latest = last.cloned().unwrap_or_default();

    BackfillHistoryBucket {
        bucket_ts,
        sample_count: samples.len() as u32,
        cpu_avg: cpu_avg.avg_f64(),
        cpu_max: (cpu_max * 100.0).round() / 100.0,
        ram_total: latest.ram_total,
        ram_used_avg: ram_used_avg.avg_f64().round() as u64,
        swap_total: latest.swap_total,
        swap_used_avg: swap_used_avg.avg_f64().round() as u64,
        disk_total: latest.disk_total,
        disk_used: latest.disk_used,
        disk_max,
        net_in_speed_max: net_in_max,
        net_out_speed_max: net_out_max,
        net_rx: latest.net_rx,
        net_tx: latest.net_tx,
        net_rx_monthly: latest.net_rx_monthly,
        net_tx_monthly: latest.net_tx_monthly,
        processes_max: proc_max,
        tcp_conn_max: tcp_max,
        udp_conn_max: udp_max,
        ping_ct_avg: p_ct.avg_opt_i64(),
        ping_cu_avg: p_cu.avg_opt_i64(),
        ping_cm_avg: p_cm.avg_opt_i64(),
        ping_bd_avg: p_bd.avg_opt_i64(),
        ping_node_1_avg: p_n1.avg_opt_i64(),
        ping_node_2_avg: p_n2.avg_opt_i64(),
        ping_node_3_avg: p_n3.avg_opt_i64(),
        ping_node_4_avg: p_n4.avg_opt_i64(),
        loss_ct_avg: l_ct.avg_opt_i64(),
        loss_cu_avg: l_cu.avg_opt_i64(),
        loss_cm_avg: l_cm.avg_opt_i64(),
        loss_bd_avg: l_bd.avg_opt_i64(),
        loss_node_1_avg: l_n1.avg_opt_i64(),
        loss_node_2_avg: l_n2.avg_opt_i64(),
        loss_node_3_avg: l_n3.avg_opt_i64(),
        loss_node_4_avg: l_n4.avg_opt_i64(),
    }
}

fn aggregate_daily_rollup(
    date: NaiveDate,
    bucket_ts: i64,
    samples: &[MetricSample],
) -> BackfillDailyRollup {
    let mut cpu_avg = AvgAcc::default();
    let mut cpu_max = 0.0f64;
    let mut ram_avg = AvgAcc::default();
    let mut ram_max = 0u64;
    let mut net_in_max = 0u64;
    let mut net_out_max = 0u64;
    let mut rx_delta = 0u64;
    let mut tx_delta = 0u64;

    let mut p_ct = AvgAcc::default();
    let mut p_cu = AvgAcc::default();
    let mut p_cm = AvgAcc::default();
    let mut p_bd = AvgAcc::default();
    let mut l_ct = AvgAcc::default();
    let mut l_cu = AvgAcc::default();
    let mut l_cm = AvgAcc::default();
    let mut l_bd = AvgAcc::default();

    let mut prev_rx: Option<u64> = None;
    let mut prev_tx: Option<u64> = None;

    for s in samples {
        cpu_avg.add(s.cpu);
        if s.cpu > cpu_max {
            cpu_max = s.cpu;
        }
        ram_avg.add(s.ram_used as f64);
        ram_max = ram_max.max(s.ram_used);
        net_in_max = net_in_max.max(s.net_in_speed);
        net_out_max = net_out_max.max(s.net_out_speed);

        if let Some(prx) = prev_rx {
            if s.net_rx >= prx {
                rx_delta = rx_delta.saturating_add(s.net_rx - prx);
            }
        }
        if let Some(ptx) = prev_tx {
            if s.net_tx >= ptx {
                tx_delta = tx_delta.saturating_add(s.net_tx - ptx);
            }
        }
        prev_rx = Some(s.net_rx);
        prev_tx = Some(s.net_tx);

        p_ct.add_probe(s.ping_ct);
        p_cu.add_probe(s.ping_cu);
        p_cm.add_probe(s.ping_cm);
        p_bd.add_probe(s.ping_bd);
        l_ct.add_probe(s.loss_ct);
        l_cu.add_probe(s.loss_cu);
        l_cm.add_probe(s.loss_cm);
        l_bd.add_probe(s.loss_bd);
    }

    let latest = samples.last().cloned().unwrap_or_default();

    BackfillDailyRollup {
        bucket_ts,
        utc_date: date.format("%Y-%m-%d").to_string(),
        sample_count: samples.len() as u32,
        cpu_avg: cpu_avg.avg_f64(),
        cpu_max: (cpu_max * 100.0).round() / 100.0,
        ram_used_avg: ram_avg.avg_f64().round() as u64,
        ram_used_max: ram_max,
        ram_total: latest.ram_total,
        disk_used: latest.disk_used,
        disk_total: latest.disk_total,
        net_in_speed_max: net_in_max,
        net_out_speed_max: net_out_max,
        net_rx_delta: rx_delta,
        net_tx_delta: tx_delta,
        ping_ct_avg: p_ct.avg_opt_i64(),
        ping_cu_avg: p_cu.avg_opt_i64(),
        ping_cm_avg: p_cm.avg_opt_i64(),
        ping_bd_avg: p_bd.avg_opt_i64(),
        loss_ct_avg: l_ct.avg_opt_i64(),
        loss_cu_avg: l_cu.avg_opt_i64(),
        loss_cm_avg: l_cm.avg_opt_i64(),
        loss_bd_avg: l_bd.avg_opt_i64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SpoolConfig;
    use chrono::TimeZone;
    use tempfile::tempdir;

    #[test]
    fn downsamples_recent_into_10m_buckets_and_old_into_daily_rollups() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SpoolConfig::with_defaults(dir.path());
        cfg.flush_batch_size = 100;
        let mut store = SpoolStore::open(cfg).expect("open");

        let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 30, 0).unwrap();

        // 10 days old -> daily_rollup tier (1 point for the whole day)
        let old1 = Utc
            .with_ymd_and_hms(2026, 6, 10, 1, 0, 0)
            .unwrap()
            .timestamp_millis();
        let old2 = Utc
            .with_ymd_and_hms(2026, 6, 10, 14, 0, 0)
            .unwrap()
            .timestamp_millis();
        let _ = store.push(
            MetricSample {
                timestamp: old1,
                cpu: 20.0,
                net_rx: 1000,
                net_tx: 500,
                ping_ct: ProbeMetric::Value(30),
                ..MetricSample::default()
            },
            now,
        );
        let _ = store.push(
            MetricSample {
                timestamp: old2,
                cpu: 60.0,
                net_rx: 4000,
                net_tx: 2500,
                ping_ct: ProbeMetric::Value(50),
                ..MetricSample::default()
            },
            now,
        );

        // 1 day old -> history tier (two samples in same 10m bucket)
        let r1 = Utc
            .with_ymd_and_hms(2026, 6, 19, 10, 1, 0)
            .unwrap()
            .timestamp_millis();
        let r2 = Utc
            .with_ymd_and_hms(2026, 6, 19, 10, 5, 0)
            .unwrap()
            .timestamp_millis();
        let _ = store.push(
            MetricSample {
                timestamp: r1,
                cpu: 10.0,
                net_in_speed: 100,
                ..MetricSample::default()
            },
            now,
        );
        let _ = store.push(
            MetricSample {
                timestamp: r2,
                cpu: 30.0,
                net_in_speed: 500,
                ..MetricSample::default()
            },
            now,
        );
        store.flush_at(now).expect("flush");

        let hist = build_history_batches(&store, now, 0, 600, 10).expect("history");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].len(), 1);
        if let BackfillPoint::History(b) = &hist[0][0] {
            assert_eq!(b.sample_count, 2);
            assert!((b.cpu_avg - 20.0).abs() < 0.01);
            assert_eq!(b.net_in_speed_max, 500);
        } else {
            panic!("expected History bucket");
        }

        let daily = build_daily_rollup_batches(&store, now, 0, 10).expect("daily");
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].len(), 1);
        if let BackfillPoint::DailyRollup(d) = &daily[0][0] {
            assert_eq!(d.utc_date, "2026-06-10");
            assert_eq!(d.sample_count, 2);
            assert!((d.cpu_avg - 40.0).abs() < 0.01);
            assert_eq!(d.net_rx_delta, 3000);
            assert_eq!(d.net_tx_delta, 2000);
            assert_eq!(d.ping_ct_avg, Some(40));
        } else {
            panic!("expected DailyRollup point");
        }
    }
}
