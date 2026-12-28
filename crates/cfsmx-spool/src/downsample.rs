//! Tiered downsampling reader producing `history` (5-15m) and `daily_rollup` (UTC day) backfill batches.

use std::collections::BTreeMap;

use cfsmx_protocol::{
    BackfillDailyRollup, BackfillHistoryBucket, BackfillPoint, DiskIoStats, MetricSample,
    ProbeMetric,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};

use crate::cursor::{DAILY_WINDOW_DAYS, DAY_MS};
use crate::store::{DiskSpaceProvider, ShardInfo, SpoolError, SpoolStore};
use crate::BackfillCursor;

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

#[derive(Debug)]
struct CachedDay {
    shard: ShardInfo,
    width_ms: i64,
    points: Vec<BackfillPoint>,
}

/// 只保留按桶聚合后的数据。游标、开桶和 UTC 日界在每次选批时重新判断。
#[derive(Debug, Default)]
pub struct BackfillIndex {
    days: BTreeMap<NaiveDate, CachedDay>,
    reads: u64,
}

impl BackfillIndex {
    /// 实际打开压缩分片的次数，包括缓存失效后的重读。
    #[must_use]
    pub const fn reads(&self) -> u64 {
        self.reads
    }

    /// 按时间顺序返回单批，history 优先。读取失败时绝不越过缺口。
    pub fn next_batch<P: DiskSpaceProvider>(
        &mut self,
        store: &SpoolStore<P>,
        now: DateTime<Utc>,
        cursor: &BackfillCursor,
        bucket_seconds: u32,
        limit: usize,
    ) -> Result<Vec<BackfillPoint>, SpoolError> {
        let shards = store.list_shards()?;
        // 回拨遍历多个日期时，只为当前历史窗口保留细桶，已确认的日汇总无需占用缓存。
        let cutoff = (now - Duration::days(RECENT_HISTORY_WINDOW_DAYS)).date_naive();
        self.days.retain(|date, cached| {
            let needed = if cached.width_ms == DAY_MS {
                !cursor.has_daily(date_start_ms(*date))
            } else {
                (cutoff..=now.date_naive()).contains(date)
            };
            needed && shards.binary_search_by_key(date, |s| s.date).is_ok()
        });
        let points = self.select(
            store,
            &shards,
            now,
            |ts| cursor.has_history(ts),
            bucket_seconds.clamp(300, 900),
            limit,
        )?;
        if !points.is_empty() {
            return Ok(points);
        }
        self.select(
            store,
            &shards,
            now,
            |ts| cursor.has_daily(ts),
            86_400,
            limit,
        )
    }

    fn select<P: DiskSpaceProvider>(
        &mut self,
        store: &SpoolStore<P>,
        shards: &[ShardInfo],
        now: DateTime<Utc>,
        confirmed: impl Fn(i64) -> bool,
        seconds: u32,
        limit: usize,
    ) -> Result<Vec<BackfillPoint>, SpoolError> {
        let daily = seconds == 86_400;
        let width_ms = i64::from(seconds) * 1000;
        let open = now.timestamp_millis().div_euclid(width_ms) * width_ms;
        let cutoff = (now - Duration::days(RECENT_HISTORY_WINDOW_DAYS)).date_naive();
        let mut batch = Vec::new();
        for shard in shards {
            // 面板实际允许 8/366 个连续日。按 UTC 日期分层（含第 7 天）保留不足一天的边界余量。
            if (shard.date < cutoff) != daily || shard.date > now.date_naive() {
                continue;
            }
            let start = date_start_ms(shard.date);
            if daily
                && (start <= 0
                    || confirmed(start)
                    || start < (now - Duration::days(DAILY_WINDOW_DAYS)).timestamp_millis())
            {
                continue;
            }
            if !self
                .days
                .get(&shard.date)
                .is_some_and(|c| c.shard == *shard && c.width_ms == width_ms)
            {
                self.reads += 1;
                let mut samples = store.read_shard_resilient(shard)?;
                samples
                    .retain(|s| s.timestamp > 0 && (start..start + DAY_MS).contains(&s.timestamp));
                samples.sort_by_key(|s| s.timestamp);
                let points = if samples.is_empty() {
                    Vec::new()
                } else if daily {
                    vec![BackfillPoint::DailyRollup(aggregate_daily_rollup(
                        shard.date, start, &samples,
                    ))]
                } else {
                    samples
                        .chunk_by(|a, b| a.timestamp / width_ms == b.timestamp / width_ms)
                        .map(|group| {
                            BackfillPoint::History(aggregate_history_bucket(
                                group[0].timestamp / width_ms * width_ms,
                                group,
                            ))
                        })
                        .collect()
                };
                self.days.insert(
                    shard.date,
                    CachedDay {
                        shard: shard.clone(),
                        width_ms,
                        points,
                    },
                );
            }
            let points = &self.days[&shard.date].points;
            batch.extend(
                points
                    .iter()
                    .take_while(|p| p.bucket_ts() < open)
                    .filter(|p| daily || (p.bucket_ts() > 0 && !confirmed(p.bucket_ts())))
                    .take(limit - batch.len())
                    .cloned(),
            );
            if batch.len() == limit {
                break;
            }
        }
        Ok(batch)
    }
}

/// 构造近期已关闭的历史桶。离线工具与常驻调度器共用分层和排序规则。
pub fn build_history_batches<P: DiskSpaceProvider>(
    store: &SpoolStore<P>,
    now: DateTime<Utc>,
    after_bucket_ts: i64,
    bucket_seconds: u32,
    max_points_per_batch: usize,
) -> Result<Vec<Vec<BackfillPoint>>, SpoolError> {
    let shards = store.list_shards()?;
    let first = shards.partition_point(|s| date_start_ms(s.date) + DAY_MS <= after_bucket_ts);
    let points = BackfillIndex::default().select(
        store,
        &shards[first..],
        now,
        |ts| ts <= after_bucket_ts,
        bucket_seconds.clamp(300, 900),
        usize::MAX,
    )?;
    Ok(chunk_points(points, max_points_per_batch.max(1)))
}

/// 构造超过七个 UTC 日期的日汇总。
pub fn build_daily_rollup_batches<P: DiskSpaceProvider>(
    store: &SpoolStore<P>,
    now: DateTime<Utc>,
    after_bucket_ts: i64,
    max_points_per_batch: usize,
) -> Result<Vec<Vec<BackfillPoint>>, SpoolError> {
    let points = BackfillIndex::default().select(
        store,
        &store.list_shards()?,
        now,
        |ts| ts <= after_bucket_ts,
        86_400,
        usize::MAX,
    )?;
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
        net_monthly_unavailable: latest.net_monthly_unavailable,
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
    fn append_during_request_only_confirms_keys_in_the_sent_snapshot() -> Result<(), SpoolError> {
        use crate::CursorStore;

        let dir = tempdir()?;
        let mut spool = SpoolStore::open(SpoolConfig::with_defaults(dir.path()))?;
        let mut cursor = CursorStore::open(dir.path())?;
        let mut index = BackfillIndex::default();
        let start = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
        let at = |minute| start + Duration::minutes(minute);
        let sample = |minute| MetricSample {
            timestamp: at(minute).timestamp_millis(),
            cpu: minute as f64,
            ..MetricSample::default()
        };
        for minute in [0, 20] {
            spool.write_batch_at([sample(minute)], at(minute))?;
        }
        let sent = index.next_batch(&spool, at(30), cursor.current(), 600, 24)?;
        assert_eq!(sent.len(), 2);
        // 请求在途时原分片又写入一个同键样本和一个独立的旧桶。
        for minute in [1, 10] {
            spool.write_batch_at([sample(minute)], at(minute))?;
        }
        cursor.acknowledge(&sent, at(30))?;
        let late = index.next_batch(&spool, at(30), cursor.current(), 600, 24)?;
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].bucket_ts(), at(10).timestamp_millis());
        cursor.acknowledge(&late, at(30))?;
        assert_eq!(index.reads(), 2);
        let archived = start + Duration::days(9);
        let daily = index.next_batch(&spool, archived, cursor.current(), 600, 24)?;
        let [BackfillPoint::DailyRollup(day)] = daily.as_slice() else {
            panic!("缺少独立日汇总");
        };
        assert_eq!(day.sample_count, 4);
        cursor.acknowledge(&daily, archived)?;
        let restarted = CursorStore::open(dir.path())?;
        for now in [at(30), archived, archived] {
            assert_eq!(
                index.next_batch(&spool, now, restarted.current(), 600, 24)?,
                Vec::<BackfillPoint>::new()
            );
        }
        assert_eq!(index.reads(), 4, "退回细桶窗口时只重建一次缓存");
        Ok(())
    }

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
