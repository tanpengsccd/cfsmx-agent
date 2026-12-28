//! Tiered, rate-limited offline backfill contract shared with CFSMX Phase 2.

use serde::{Deserialize, Serialize};

use crate::metrics::DiskIoStats;

/// Backfill payload schema version.
pub const BACKFILL_SCHEMA_VERSION: u8 = 1;

/// Granularity tier for offline backfill batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackfillTier {
    /// Recent offline data (`<= 7 days`), aggregated into 5-15 minute buckets (default 10m).
    History,
    /// Older offline data (`> 7 days` up to `365 days`), aggregated into 1 UTC day per row.
    DailyRollup,
}

impl BackfillTier {
    /// Returns the wire string identifier used in idempotency keys `(server_id, tier, bucket_ts)`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::History => "history",
            Self::DailyRollup => "daily_rollup",
        }
    }
}

/// Aggregated history bucket for `tier = "history"` (`<= 7 days`).
///
/// Field aggregation matches CFSMX `HISTORY_METRIC_AGGREGATION_POLICY`:
/// - `avg` for CPU, RAM used, Swap used, latency & packet loss
/// - `max` for network speeds, disk I/O, processes, TCP/UDP connections
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct BackfillHistoryBucket {
    /// Deterministic bucket start timestamp in Unix milliseconds (aligned to `bucket_seconds`).
    pub bucket_ts: i64,
    /// Number of raw samples merged into this bucket.
    pub sample_count: u32,
    /// Average CPU percentage.
    pub cpu_avg: f64,
    /// Peak CPU percentage.
    pub cpu_max: f64,
    /// Total RAM in MiB.
    pub ram_total: u64,
    /// Average RAM used in MiB.
    pub ram_used_avg: u64,
    /// Total Swap in MiB.
    pub swap_total: u64,
    /// Average Swap used in MiB.
    pub swap_used_avg: u64,
    /// Total Disk in MiB.
    pub disk_total: u64,
    /// Latest Disk used in MiB.
    pub disk_used: u64,
    /// Peak disk I/O stats in the bucket.
    pub disk_max: DiskIoStats,
    /// Peak inbound speed in bytes/sec.
    pub net_in_speed_max: u64,
    /// Peak outbound speed in bytes/sec.
    pub net_out_speed_max: u64,
    /// Latest cumulative RX bytes in bucket.
    pub net_rx: u64,
    /// Latest cumulative TX bytes in bucket.
    pub net_tx: u64,
    /// Latest monthly RX bytes in bucket.
    #[serde(skip)]
    pub net_rx_monthly: u64,
    /// Latest monthly TX bytes in bucket.
    #[serde(skip)]
    pub net_tx_monthly: u64,
    /// 和累计一起取自桶内最新样本。
    #[serde(skip)]
    pub net_monthly_unavailable: bool,
    /// Peak process count.
    pub processes_max: u32,
    /// Peak TCP connections.
    pub tcp_conn_max: u32,
    /// Peak UDP sockets.
    pub udp_conn_max: u32,
    /// Average probe RTTs in ms (`None` if unmeasured/disabled).
    pub ping_ct_avg: Option<i64>,
    pub ping_cu_avg: Option<i64>,
    pub ping_cm_avg: Option<i64>,
    pub ping_bd_avg: Option<i64>,
    pub ping_node_1_avg: Option<i64>,
    pub ping_node_2_avg: Option<i64>,
    pub ping_node_3_avg: Option<i64>,
    pub ping_node_4_avg: Option<i64>,
    /// Average probe packet loss percentage (`None` if unmeasured/disabled).
    pub loss_ct_avg: Option<i64>,
    pub loss_cu_avg: Option<i64>,
    pub loss_cm_avg: Option<i64>,
    pub loss_bd_avg: Option<i64>,
    pub loss_node_1_avg: Option<i64>,
    pub loss_node_2_avg: Option<i64>,
    pub loss_node_3_avg: Option<i64>,
    pub loss_node_4_avg: Option<i64>,
}

crate::monthly::monthly_wire!(BackfillHistoryBucket, "BackfillHistoryBucket");

/// Daily summary rollup for `tier = "daily_rollup"` (`7..=365 days`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackfillDailyRollup {
    /// UTC day start timestamp in Unix milliseconds (`YYYY-MM-DDT00:00:00Z`).
    pub bucket_ts: i64,
    /// UTC date string (`YYYY-MM-DD`).
    pub utc_date: String,
    /// Number of raw samples merged into this UTC day.
    pub sample_count: u32,
    /// Daily average CPU usage (%).
    pub cpu_avg: f64,
    /// Daily peak CPU usage (%).
    pub cpu_max: f64,
    /// Daily average RAM used (MiB).
    pub ram_used_avg: u64,
    /// Daily peak RAM used (MiB).
    pub ram_used_max: u64,
    /// Total RAM (MiB).
    pub ram_total: u64,
    /// Latest Disk used (MiB).
    pub disk_used: u64,
    /// Total Disk (MiB).
    pub disk_total: u64,
    /// Peak inbound speed in bytes/sec.
    pub net_in_speed_max: u64,
    /// Peak outbound speed in bytes/sec.
    pub net_out_speed_max: u64,
    /// Total RX bytes transferred during this UTC day.
    pub net_rx_delta: u64,
    /// Total TX bytes transferred during this UTC day.
    pub net_tx_delta: u64,
    /// Average China Telecom / Unicom / Mobile / Baidu latency (ms).
    pub ping_ct_avg: Option<i64>,
    pub ping_cu_avg: Option<i64>,
    pub ping_cm_avg: Option<i64>,
    pub ping_bd_avg: Option<i64>,
    /// Average China Telecom / Unicom / Mobile / Baidu packet loss (%).
    pub loss_ct_avg: Option<i64>,
    pub loss_cu_avg: Option<i64>,
    pub loss_cm_avg: Option<i64>,
    pub loss_bd_avg: Option<i64>,
}

/// Polymorphic point payload sent in a [`BackfillRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BackfillPoint {
    /// 5-15 minute history bucket.
    History(BackfillHistoryBucket),
    /// UTC daily rollup summary.
    DailyRollup(BackfillDailyRollup),
}

impl BackfillPoint {
    /// Returns the deterministic `bucket_ts` (Unix milliseconds) for idempotency `(server_id, tier, bucket_ts)`.
    #[must_use]
    pub const fn bucket_ts(&self) -> i64 {
        match self {
            Self::History(b) => b.bucket_ts,
            Self::DailyRollup(d) => d.bucket_ts,
        }
    }
}

/// HTTP `POST /api/agent/backfill` request body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackfillRequest {
    /// Contract schema version (`1`).
    pub schema_version: u8,
    /// Target server UUID.
    pub server_id: String,
    /// Backfill granularity tier.
    pub tier: BackfillTier,
    /// Bucket duration in seconds (`600` for 10m history, `86400` for daily rollup).
    pub bucket_seconds: u32,
    /// Always `true` so historical backfill never fires real-time alert notifications.
    pub skip_alerts: bool,
    /// Ordered points; each is idempotently keyed by `(server_id, tier, bucket_ts)`.
    pub points: Vec<BackfillPoint>,
}

/// HTTP response body from `POST /api/agent/backfill`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackfillResponse {
    /// Whether the batch succeeded.
    pub ok: bool,
    /// Number of newly inserted points.
    pub accepted: usize,
    /// Number of already-present duplicate points skipped via idempotency key.
    pub deduplicated: usize,
    /// Highest `bucket_ts` persisted so far.
    pub highest_bucket_ts: Option<i64>,
    /// Optional server-requested cooldown before next backfill batch (seconds).
    pub retry_after_sec: Option<u64>,
}
