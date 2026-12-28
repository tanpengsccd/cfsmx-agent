//! Low-priority, rate-limited background backfill scheduler for offline spooled metrics.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;
use tokio::time::Instant;

use cfsmx_protocol::{
    derive_backfill_url, AgentConfig, BackfillPoint, BackfillRequest, BackfillResponse,
    BackfillTier, AGENT_CONFIG_SCHEMA_HEADER, AGENT_CONFIG_SCHEMA_VERSION, AGENT_SECRET_HEADER,
    AGENT_VERSION_HEADER, BACKFILL_SCHEMA_VERSION,
};
use cfsmx_spool::{BackfillIndex, CursorStore, DiskSpaceProvider, SpoolStore};
use chrono::{DateTime, Utc};
use http::header::USER_AGENT;
use rand::Rng;
use tracing::{info, warn};

use crate::AGENT_VERSION;

/// Default minimum interval between backfill batches (20 seconds).
pub const DEFAULT_BACKFILL_INTERVAL_SECS: u64 = 20;
/// Default maximum points per backfill batch.
pub const DEFAULT_BACKFILL_BATCH_POINTS: usize = 24;
/// Default history aggregation bucket width (10 minutes = 600s).
pub const DEFAULT_HISTORY_BUCKET_SECS: u32 = 600;
/// Re-probe delay when an older panel returns `404`/`405` (6 hours).
const UNSUPPORTED_REPROBE_SECS: u64 = 6 * 3600;
/// Maximum exponential backoff on `429`/`503` (30 minutes).
const MAX_BACKOFF_SECS: u64 = 1800;

/// Outcome of a single backfill batch attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackfillStepOutcome {
    /// No pending points to upload.
    Idle,
    /// Skipped because cooldown/backoff/unsupported timer has not elapsed.
    Deferred,
    /// Batch accepted and cursor advanced.
    Uploaded {
        tier: BackfillTier,
        accepted: usize,
        deduplicated: usize,
        highest_ts: i64,
    },
    /// Older panel does not expose `/api/agent/backfill` yet (`404`/`405`); silently deferred.
    UnsupportedPanel,
    /// Panel throttled or unavailable (`429`/`503`/network); backoff increased.
    Backoff { retry_after_secs: u64 },
}

/// Rate-limited background backfill state machine.
#[derive(Debug)]
pub struct BackfillScheduler {
    client: reqwest::Client,
    min_interval: Duration,
    max_jitter_secs: u64,
    bucket_seconds: u32,
    max_points_per_batch: usize,
    next_allowed_at: Option<Instant>,
    consecutive_failures: u32,
    destination: Option<u64>,
    index: BackfillIndex,
}

impl Default for BackfillScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl BackfillScheduler {
    /// Creates a backfill scheduler with production rate-limit defaults (1 batch / 20s + jitter).
    #[must_use]
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            min_interval: Duration::from_secs(DEFAULT_BACKFILL_INTERVAL_SECS),
            max_jitter_secs: 5,
            bucket_seconds: DEFAULT_HISTORY_BUCKET_SECS,
            max_points_per_batch: DEFAULT_BACKFILL_BATCH_POINTS,
            next_allowed_at: None,
            consecutive_failures: 0,
            destination: None,
            index: BackfillIndex::default(),
        }
    }

    /// Creates a scheduler with custom cadence (used by deterministic integration tests).
    #[must_use]
    pub fn with_cadence(
        min_interval: Duration,
        max_jitter_secs: u64,
        bucket_seconds: u32,
        max_points_per_batch: usize,
    ) -> Self {
        let mut s = Self::new();
        s.min_interval = min_interval;
        s.max_jitter_secs = max_jitter_secs;
        s.bucket_seconds = bucket_seconds.clamp(300, 900);
        s.max_points_per_batch = max_points_per_batch.clamp(1, 48);
        s
    }

    /// 本调度器累计解压次数，用于诊断空闲重复读取。
    #[must_use]
    pub const fn shard_reads(&self) -> u64 {
        self.index.reads()
    }

    /// Attempts to upload at most ONE backfill batch if rate-limit and health gates allow.
    ///
    /// Callers MUST only invoke this when the live panel connection is healthy (live heartbeat always has priority).
    pub async fn tick<P: DiskSpaceProvider>(
        &mut self,
        cfg: &AgentConfig,
        store: &SpoolStore<P>,
        cursor: &mut CursorStore,
        now: DateTime<Utc>,
    ) -> BackfillStepOutcome {
        if cfg.server_id.trim().is_empty() || cfg.secret.trim().is_empty() {
            return BackfillStepOutcome::Deferred;
        }
        let bound = crate::destination::Destination::from_config(cfg)
            .is_some_and(|owner| owner.matches(store, cursor));
        // 退避只属于当前实例的目的地与鉴权配置，修复配置后可以立即探测。
        let mut key = DefaultHasher::new();
        (
            &cfg.worker_url,
            &cfg.backfill_url,
            &cfg.server_id,
            &cfg.secret,
            &cfg.ua,
            &store.config().dir,
            bound,
        )
            .hash(&mut key);
        let destination = key.finish();
        if self.destination != Some(destination) {
            self.destination = Some(destination);
            self.next_allowed_at = None;
            self.consecutive_failures = 0;
        }
        if self.next_allowed_at.is_some_and(|at| Instant::now() < at) {
            return BackfillStepOutcome::Deferred;
        }
        if !bound {
            warn!("分片、游标与当前节点归属不一致，暂停补传并保留原文件");
            return self.pause_permanent();
        }
        let mut index = std::mem::take(&mut self.index);
        let reader = store.reader();
        let current = cursor.current().clone();
        let seconds = self.bucket_seconds;
        let limit = self.max_points_per_batch;
        let scan = tokio::task::spawn_blocking(move || {
            let points = index.next_batch(&reader, now, &current, seconds, limit);
            (index, points)
        })
        .await;
        let Ok((index, result)) = scan else {
            warn!("离线扫描任务异常，稍后重试");
            return self.schedule_backoff(None);
        };
        self.index = index;
        let points = match result {
            Ok(points) => points,
            Err(err) => {
                warn!(error=%err,"离线分片读取失败，游标保持不变");
                return self.schedule_backoff(None);
            }
        };
        let (tier, bucket_seconds) = match points.first() {
            Some(BackfillPoint::History(_)) => (BackfillTier::History, seconds),
            Some(BackfillPoint::DailyRollup(_)) => (BackfillTier::DailyRollup, 86_400),
            None => return BackfillStepOutcome::Idle,
        };
        let Ok(url) = derive_backfill_url(&cfg.worker_url, &cfg.backfill_url) else {
            warn!("补传地址无效，等待修正配置");
            return self.pause_permanent();
        };

        let highest_in_batch = points
            .iter()
            .map(BackfillPoint::bucket_ts)
            .max()
            .unwrap_or(0);
        let request = BackfillRequest {
            schema_version: BACKFILL_SCHEMA_VERSION,
            server_id: cfg.server_id.clone(),
            tier,
            bucket_seconds,
            skip_alerts: true,
            points,
        };

        let resp = self
            .client
            .post(&url)
            .header(USER_AGENT, &cfg.ua)
            .header(AGENT_SECRET_HEADER, &cfg.secret)
            .header(
                AGENT_CONFIG_SCHEMA_HEADER,
                AGENT_CONFIG_SCHEMA_VERSION.to_string(),
            )
            .header(AGENT_VERSION_HEADER, AGENT_VERSION)
            .json(&request)
            .send()
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(err) => {
                warn!(
                    timeout = err.is_timeout(),
                    connect = err.is_connect(),
                    "补传网络请求失败，保留未确认批次"
                );
                return self.schedule_backoff(None);
            }
        };
        let status = resp.status();
        let code = status.as_u16();
        if matches!(code, 404 | 405) {
            info!(status = code, "面板未提供补传端点或节点，六小时后重新探测");
            self.pause_permanent();
            return BackfillStepOutcome::UnsupportedPanel;
        }
        if status.is_client_error() && !matches!(code, 408 | 425 | 429) {
            warn!(
                status = code,
                tier = tier.as_str(),
                "面板拒绝补传，保留分片，配置修复或六小时后重新探测"
            );
            return self.pause_permanent();
        }
        if !status.is_success() {
            let retry_after = resp
                .headers()
                .get("Retry-After")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            warn!(status = code, "面板暂不可用，退避后重试补传");
            return self.schedule_backoff(retry_after);
        }
        let Some(body) = read_ack(resp).await else {
            warn!(status = code, "补传响应缺失、过大或格式错误，游标保持不变");
            return self.schedule_backoff(None);
        };
        if !body.ok
            || body.accepted.checked_add(body.deduplicated) != Some(request.points.len())
            || body.highest_bucket_ts != Some(highest_in_batch)
        {
            warn!(
                status = code,
                ok = body.ok,
                accepted = body.accepted,
                deduplicated = body.deduplicated,
                expected = request.points.len(),
                highest_matches = body.highest_bucket_ts == Some(highest_in_batch),
                "补传回执不完整，保留整批重试"
            );
            return self.schedule_backoff(None);
        }
        let advanced_ts = highest_in_batch;
        let cursor_res = match tier {
            BackfillTier::History => cursor.advance_history(advanced_ts),
            BackfillTier::DailyRollup => cursor.advance_daily_rollup(advanced_ts),
        };
        if let Err(err) = cursor_res {
            warn!(status=code,error = %err, "补传游标落盘失败，保留整批幂等重试");
            return self.schedule_backoff(None);
        }

        self.consecutive_failures = 0;
        let jitter = if self.max_jitter_secs > 0 {
            rand::thread_rng().gen_range(0..=self.max_jitter_secs)
        } else {
            0
        };
        let cooldown = body.retry_after_sec.map_or(self.min_interval, |secs| {
            Duration::from_secs(secs.min(MAX_BACKOFF_SECS)).max(self.min_interval)
        }) + Duration::from_secs(jitter);
        self.next_allowed_at = Some(Instant::now() + cooldown);

        info!(
            status = code,
            tier = tier.as_str(),
            accepted = body.accepted,
            deduplicated = body.deduplicated,
            highest_ts = advanced_ts,
            "backfill batch uploaded"
        );
        BackfillStepOutcome::Uploaded {
            tier,
            accepted: body.accepted,
            deduplicated: body.deduplicated,
            highest_ts: advanced_ts,
        }
    }

    fn pause_permanent(&mut self) -> BackfillStepOutcome {
        self.next_allowed_at = Some(Instant::now() + Duration::from_secs(UNSUPPORTED_REPROBE_SECS));
        BackfillStepOutcome::Backoff {
            retry_after_secs: UNSUPPORTED_REPROBE_SECS,
        }
    }

    fn schedule_backoff(&mut self, retry_after_hint: Option<u64>) -> BackfillStepOutcome {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let exp = (30u64).saturating_mul(1u64 << self.consecutive_failures.min(6));
        let delay_secs = retry_after_hint.unwrap_or(exp).clamp(10, MAX_BACKOFF_SECS);
        self.next_allowed_at = Some(Instant::now() + Duration::from_secs(delay_secs));
        BackfillStepOutcome::Backoff {
            retry_after_secs: delay_secs,
        }
    }
}

// 避免不受信任的响应无限分配或把原文写入日志。
async fn read_ack(mut response: reqwest::Response) -> Option<BackfillResponse> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len().saturating_add(chunk.len()) > 16 * 1024 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).ok()
}
