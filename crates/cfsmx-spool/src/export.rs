//! Streaming offline export of full-precision spool samples in JSONL or CSV format.

use std::io::Write;

use cfsmx_protocol::{MetricSample, ProbeMetric};
use chrono::{DateTime, Utc};

use crate::store::{DiskSpaceProvider, SpoolError, SpoolStore};

/// Supported offline export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// Newline-delimited full-precision JSON objects.
    Jsonl,
    /// RFC-4180 CSV with header row.
    Csv,
}

/// Time-range filter and format configuration for [`export_samples`].
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Inclusive lower bound (UTC).
    pub from: Option<DateTime<Utc>>,
    /// Inclusive upper bound (UTC).
    pub to: Option<DateTime<Utc>>,
    /// Output encoding format.
    pub format: ExportFormat,
}

/// Export completion summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportSummary {
    /// Number of shards scanned.
    pub shards_scanned: usize,
    /// Number of samples emitted.
    pub samples_exported: usize,
}

/// Streams matching full-precision samples directly to `writer` without loading all shards into RAM.
pub fn export_samples<P: DiskSpaceProvider, W: Write>(
    store: &SpoolStore<P>,
    options: &ExportOptions,
    mut writer: W,
) -> Result<ExportSummary, SpoolError> {
    let from_ms = options.from.map(|dt| dt.timestamp_millis());
    let to_ms = options.to.map(|dt| dt.timestamp_millis());
    let from_date = options.from.map(|dt| dt.date_naive());
    let to_date = options.to.map(|dt| dt.date_naive());

    if options.format == ExportFormat::Csv {
        writeln!(
            writer,
            "timestamp_ms,cpu,ram_used_mb,ram_total_mb,swap_used_mb,disk_used_mb,disk_total_mb,net_in_speed,net_out_speed,net_rx,net_tx,net_rx_monthly,net_tx_monthly,tcp_conn,udp_conn,ping_ct,ping_cu,ping_cm,ping_bd,loss_ct,loss_cu,loss_cm,loss_bd"
        )?;
    }

    let mut summary = ExportSummary::default();
    for shard in store.list_shards()? {
        if let Some(fd) = from_date {
            if shard.date < fd {
                continue;
            }
        }
        if let Some(td) = to_date {
            if shard.date > td {
                continue;
            }
        }
        summary.shards_scanned += 1;
        for sample in store.read_shard(&shard, false)? {
            if let Some(f) = from_ms {
                if sample.timestamp < f {
                    continue;
                }
            }
            if let Some(t) = to_ms {
                if sample.timestamp > t {
                    continue;
                }
            }
            match options.format {
                ExportFormat::Jsonl => {
                    serde_json::to_writer(&mut writer, &sample)?;
                    writer.write_all(b"\n")?;
                }
                ExportFormat::Csv => {
                    write_csv_row(&mut writer, &sample)?;
                }
            }
            summary.samples_exported += 1;
        }
    }
    writer.flush()?;
    Ok(summary)
}

fn write_csv_row<W: Write>(writer: &mut W, s: &MetricSample) -> Result<(), std::io::Error> {
    let (rx, tx) = s.monthly_totals().unzip();
    writeln!(
        writer,
        "{},{:.2},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        s.timestamp,
        s.cpu,
        s.ram_used,
        s.ram_total,
        s.swap_used,
        s.disk_used,
        s.disk_total,
        s.net_in_speed,
        s.net_out_speed,
        s.net_rx,
        s.net_tx,
        rx.map(|v| v.to_string()).unwrap_or_default(),
        tx.map(|v| v.to_string()).unwrap_or_default(),
        s.tcp_conn,
        s.udp_conn,
        probe_csv(s.ping_ct),
        probe_csv(s.ping_cu),
        probe_csv(s.ping_cm),
        probe_csv(s.ping_bd),
        probe_csv(s.loss_ct),
        probe_csv(s.loss_cu),
        probe_csv(s.loss_cm),
        probe_csv(s.loss_bd),
    )
}

fn probe_csv(metric: ProbeMetric) -> String {
    match metric {
        ProbeMetric::Value(v) => v.to_string(),
        ProbeMetric::Disabled | ProbeMetric::Missing => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SpoolConfig;
    use chrono::TimeZone;
    use tempfile::tempdir;

    #[test]
    fn exports_time_window_in_jsonl_and_csv() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SpoolConfig::with_defaults(dir.path());
        cfg.flush_batch_size = 10;
        let mut store = SpoolStore::open(cfg).expect("open");
        let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 0, 0).unwrap();

        let t1 = Utc.with_ymd_and_hms(2026, 6, 18, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 6, 19, 10, 0, 0).unwrap();
        let t3 = Utc.with_ymd_and_hms(2026, 6, 20, 10, 0, 0).unwrap();
        for (dt, cpu) in [(t1, 11.0), (t2, 22.0), (t3, 33.0)] {
            let _ = store.push(
                MetricSample {
                    timestamp: dt.timestamp_millis(),
                    cpu,
                    ping_ct: ProbeMetric::Value(25),
                    ..MetricSample::default()
                },
                now,
            );
        }
        store.flush_at(now).expect("flush");

        let mut jsonl_buf = Vec::new();
        let summary = export_samples(
            &store,
            &ExportOptions {
                from: Some(t2),
                to: Some(t3),
                format: ExportFormat::Jsonl,
            },
            &mut jsonl_buf,
        )
        .expect("export jsonl");
        assert_eq!(summary.samples_exported, 2);
        let text = String::from_utf8(jsonl_buf).expect("utf8");
        assert_eq!(text.lines().count(), 2);

        let mut csv_buf = Vec::new();
        let csv_summary = export_samples(
            &store,
            &ExportOptions {
                from: Some(t1),
                to: Some(t3),
                format: ExportFormat::Csv,
            },
            &mut csv_buf,
        )
        .expect("export csv");
        assert_eq!(csv_summary.samples_exported, 3);
        let csv_text = String::from_utf8(csv_buf).expect("utf8");
        assert_eq!(csv_text.lines().count(), 4); // header + 3 rows
        assert!(csv_text.contains(",25,"));
    }
}
