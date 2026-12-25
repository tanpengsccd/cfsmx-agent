//! Low-priority, rate-limited background backfill scheduler for offline spooled metrics.

use std::time::{Duration, Instant};

use cfsmx_protocol::{
    derive_backfill_url, AgentConfig, BackfillPoint, BackfillRequest, BackfillResponse,
    BackfillTier, AGENT_CONFIG_SCHEMA_HEADER, AGENT_CONFIG_SCHEMA_VERSION, AGENT_SECRET_HEADER,
    AGENT_VERSION_HEADER, BACKFILL_SCHEMA_VERSION,
};
use cfsmx_spool::{
    build_daily_rollup_batches, build_history_batches, CursorStore, DiskSpaceProvider, SpoolStore,
};
use chrono::{DateTime, Utc};
use http::header::USER_AGENT;
use rand::Rng;
use reqwest::StatusCode;
use tracing::{debug, info, warn};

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
    panel_unsupported_until: Option<Instant>,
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
            panel_unsupported_until: None,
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
        s.bucket_seconds = bucket_seconds;
        s.max_points_per_batch = max_points_per_batch.max(1);
        s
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
        let now_inst = Instant::now();
        if let Some(until) = self.panel_unsupported_until {
            if now_inst < until {
                return BackfillStepOutcome::Deferred;
            }
            self.panel_unsupported_until = None;
        }
        if let Some(next_at) = self.next_allowed_at {
            if now_inst < next_at {
                return BackfillStepOutcome::Deferred;
            }
        }

        let Ok(url) = derive_backfill_url(&cfg.worker_url, &cfg.backfill_url) else {
            return BackfillStepOutcome::Deferred;
        };

        // Prioritize recent history tier first, then older daily rollups
        let next_batch = self.pick_next_batch(store, cursor, now);
        let Some((tier, bucket_seconds, points)) = next_batch else {
            return BackfillStepOutcome::Idle;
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
                debug!(error = %err, "backfill network error; backing off");
                return self.schedule_backoff(None);
            }
        };

        let status = resp.status();
        if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
            debug!(
                status = status.as_u16(),
                url = %url,
                "panel does not support backfill endpoint yet; will re-probe later"
            );
            self.panel_unsupported_until =
                Some(Instant::now() + Duration::from_secs(UNSUPPORTED_REPROBE_SECS));
            return BackfillStepOutcome::UnsupportedPanel;
        }

        if status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::SERVICE_UNAVAILABLE
            || status.is_server_error()
        {
            let retry_after = resp
                .headers()
                .get("Retry-After")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            warn!(
                status = status.as_u16(),
                "backfill throttled/unavailable; pausing"
            );
            return self.schedule_backoff(retry_after);
        }

        if !status.is_success() {
            warn!(status = status.as_u16(), "backfill rejected; backing off");
            return self.schedule_backoff(None);
        }

        let body: BackfillResponse = resp.json().await.unwrap_or(BackfillResponse {
            ok: true,
            accepted: request.points.len(),
            deduplicated: 0,
            highest_bucket_ts: Some(highest_in_batch),
            retry_after_sec: None,
        });

        let advanced_ts = body.highest_bucket_ts.unwrap_or(highest_in_batch);
        let cursor_res = match tier {
            BackfillTier::History => cursor.advance_history(advanced_ts),
            BackfillTier::DailyRollup => cursor.advance_daily_rollup(advanced_ts),
        };
        if let Err(err) = cursor_res {
            warn!(error = %err, "failed to persist backfill cursor");
        }

        self.consecutive_failures = 0;
        let jitter = if self.max_jitter_secs > 0 {
            rand::thread_rng().gen_range(0..=self.max_jitter_secs)
        } else {
            0
        };
        let cooldown = body
            .retry_after_sec
            .map_or(self.min_interval, Duration::from_secs)
            + Duration::from_secs(jitter);
        self.next_allowed_at = Some(Instant::now() + cooldown);

        info!(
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

    fn pick_next_batch<P: DiskSpaceProvider>(
        &self,
        store: &SpoolStore<P>,
        cursor: &CursorStore,
        now: DateTime<Utc>,
    ) -> Option<(BackfillTier, u32, Vec<BackfillPoint>)> {
        let cur = cursor.current();
        if let Ok(mut hist_batches) = build_history_batches(
            store,
            now,
            cur.last_history_bucket_ts,
            self.bucket_seconds,
            self.max_points_per_batch,
        ) {
            if !hist_batches.is_empty() {
                return Some((
                    BackfillTier::History,
                    self.bucket_seconds,
                    hist_batches.remove(0),
                ));
            }
        }
        if let Ok(mut daily_batches) = build_daily_rollup_batches(
            store,
            now,
            cur.last_daily_rollup_ts,
            self.max_points_per_batch,
        ) {
            if !daily_batches.is_empty() {
                return Some((BackfillTier::DailyRollup, 86_400, daily_batches.remove(0)));
            }
        }
        None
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
