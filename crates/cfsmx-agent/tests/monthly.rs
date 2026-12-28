//! 月账未知在离线分片、导出和补传中必须保持原样。

use cfsmx_agent::daemon::persist_offline_samples;
use cfsmx_protocol::{BackfillPoint, MetricSample};
use cfsmx_spool::{
    export_samples, BackfillIndex, CursorStore, ExportFormat, ExportOptions, SpoolConfig,
    SpoolStore,
};
use chrono::{Duration, TimeZone, Utc};
use serde_json::{json, Value};

fn unknown(point: &Value) {
    assert_eq!(point["net_monthly_unavailable"], true);
    assert!(point.get("net_rx_monthly").is_none());
    assert!(point.get("net_tx_monthly").is_none());
}

fn known(point: &Value, rx: u64, tx: u64) {
    assert!(point.get("net_monthly_unavailable").is_none());
    assert_eq!(point["net_rx_monthly"], rx);
    assert_eq!(point["net_tx_monthly"], tx);
}

#[test]
fn monthly_wire_spool_retry_and_history() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = || SpoolConfig::with_defaults(dir.path());
    let start = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
    let now = start + Duration::hours(1);
    let mut store = SpoolStore::open(config())?;
    let mut samples = Vec::new();
    // 按乱序送入，分别覆盖桶尾未知、桶尾恢复、旧格式真零。
    for (minute, totals) in [
        (2, None),
        (1, Some((80, 30))),
        (12, Some((90, 40))),
        (11, None),
        (20, Some((0, 0))),
    ] {
        let mut wire = serde_json::to_value(MetricSample {
            timestamp: (start + Duration::minutes(minute)).timestamp_millis(),
            net_rx: 420,
            cpu: 17.0,
            ..Default::default()
        })?;
        if let Some((rx, tx)) = totals {
            wire["net_rx_monthly"] = json!(rx);
            wire["net_tx_monthly"] = json!(tx);
        } else {
            wire.as_object_mut().unwrap().remove("net_rx_monthly");
            wire.as_object_mut().unwrap().remove("net_tx_monthly");
            wire["net_monthly_unavailable"] = json!(true);
        }
        let sample = serde_json::from_value::<MetricSample>(wire.clone())?;
        assert_eq!(serde_json::to_value(&sample)?, wire);
        samples.push(sample);
    }
    persist_offline_samples(&mut store, samples, now)?;
    drop(store);
    let store = SpoolStore::open(config())?;
    let mut cursor = CursorStore::open(dir.path())?;
    let mut index = BackfillIndex::default();
    let batch = index.next_batch(&store, now, cursor.current(), 600, 24)?;
    assert_eq!(batch.len(), 3);
    let points = serde_json::to_value(&batch)?;
    unknown(&points[0]);
    assert_eq!(points[0]["cpu_avg"], 17.0);
    assert_eq!(points[0]["net_rx"], 420);
    assert_eq!(points[0]["sample_count"], 2);
    known(&points[1], 90, 40);
    known(&points[2], 0, 0);
    assert_eq!(serde_json::from_value::<Vec<BackfillPoint>>(points)?, batch);
    assert_eq!(
        index.next_batch(&store, now, cursor.current(), 600, 24)?,
        batch
    );
    assert_eq!(index.reads(), 1);
    cursor.acknowledge(&batch, now)?;
    assert_eq!(
        index.next_batch(&store, now, cursor.current(), 600, 24)?,
        Vec::<BackfillPoint>::new()
    );
    let daily = index.next_batch(&store, now + Duration::days(9), cursor.current(), 600, 24)?;
    assert_eq!(daily.len(), 1);
    assert!(!serde_json::to_string(&daily)?.contains("monthly"));

    let export = |format| -> anyhow::Result<String> {
        let mut output = Vec::new();
        let opts = ExportOptions {
            from: None,
            to: None,
            format,
        };
        assert_eq!(
            export_samples(&store, &opts, &mut output)?.samples_exported,
            5
        );
        Ok(String::from_utf8(output)?)
    };
    let rows = export(ExportFormat::Jsonl)?;
    let csv = export(ExportFormat::Csv)?;
    for (row, line) in rows.lines().zip(csv.lines().skip(1)) {
        let point: Value = serde_json::from_str(row)?;
        let fields: Vec<_> = line.split(',').collect();
        if point["net_monthly_unavailable"] == true {
            unknown(&point);
            assert_eq!(&fields[11..13], ["", ""]);
        } else {
            assert_eq!(fields[11].parse::<u64>()?, point["net_rx_monthly"]);
            assert_eq!(fields[12].parse::<u64>()?, point["net_tx_monthly"]);
        }
    }
    Ok(())
}
