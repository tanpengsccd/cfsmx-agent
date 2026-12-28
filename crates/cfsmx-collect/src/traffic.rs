//! Atomic monthly traffic ledger compatible with legacy `cf-probe` `traffic.dat`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::system::NetBytes;

const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;
/// Maximum timezone offset spread (`UTC-12` to `UTC+14`) tolerated when comparing a saved
/// `period_start` against the current billing-cycle start so timezone shifts never wipe monthly totals.
pub const PERIOD_START_TZ_TOLERANCE_SECS: i64 = 14 * 3600;

/// Errors raised while loading or persisting monthly traffic state.
#[derive(Debug, Error)]
pub enum TrafficError {
    /// Filesystem I/O failure.
    #[error("traffic ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization error.
    #[error("traffic ledger JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid correction input.
    #[error("invalid traffic correction: {0}")]
    InvalidCorrection(String),
}

/// Persisted billing-period network traffic counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficState {
    /// Previous raw cumulative interface RX bytes.
    pub rx_prev: u64,
    /// Previous raw cumulative interface TX bytes.
    pub tx_prev: u64,
    /// Accumulated billing-period RX bytes.
    pub rx_period: u64,
    /// Accumulated billing-period TX bytes.
    pub tx_period: u64,
    /// Unix timestamp (seconds) of the last update.
    pub last_check: i64,
    /// Unix timestamp (seconds) of the billing period start (`0` if `reset_day == 0`).
    pub period_start: i64,
    /// Interface filter string this ledger tracks.
    pub interface: String,
    /// Fingerprint of active network interfaces (prevents spikes when NIC set changes).
    pub source_fp: String,
}

/// Monthly traffic ledger with atomic durability (`.tmp` + `sync_all` + `rename`).
#[derive(Debug)]
pub struct TrafficLedger {
    path: PathBuf,
    state: TrafficState,
    dirty: bool,
    // 启动时旧账暂不可读，保存首样本，恢复后只补算到首样本为止的差额。
    pending_base: Option<Box<TrafficState>>,
}

impl TrafficLedger {
    /// 优先读取主账本。只有主文件丢失或损坏时才使用上次同步的镜像。
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, TrafficError> {
        let path = path.into();
        let backup = backup_path(&path);
        let mut dirty = false;
        let state = if let Some(primary) = load_snapshot(&path)? {
            if let Err(err) = cfsmx_storage::protect(&backup) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %err, "流量镜像权限检查失败，保留主账本");
                }
            }
            primary
        } else if let Some(saved) = load_snapshot(&backup)? {
            tracing::warn!("主账本不可用，已载入上次同步的流量镜像");
            dirty = true;
            saved
        } else {
            TrafficState::default()
        };
        Ok(Self {
            path,
            state,
            dirty,
            pending_base: None,
        })
    }

    /// 守护进程遇到暂时的读取故障时继续采样，读回旧账前禁止用新样本覆盖。
    #[must_use]
    pub fn open_for_collection(path: &Path) -> Self {
        Self::open(path).unwrap_or_else(|err| {
            tracing::warn!(error=%err, "无法读取月账本，暂计本次运行增量，落盘前重试读取");
            Self {
                path: path.to_path_buf(),
                state: TrafficState::default(),
                dirty: false,
                pending_base: Some(Box::default()),
            }
        })
    }

    /// Creates a ledger directly from an imported [`TrafficState`] and marks it dirty.
    #[must_use]
    pub fn from_state(path: impl Into<PathBuf>, state: TrafficState) -> Self {
        Self {
            path: path.into(),
            state,
            dirty: true,
            pending_base: None,
        }
    }

    /// Returns a read-only view of the current state.
    #[must_use]
    pub const fn state(&self) -> &TrafficState {
        &self.state
    }

    /// Updates monthly counters from fresh interface counters at `now`, handling:
    /// - billing-cycle rollover based on `reset_day` (`0` = never reset, `1..=31`) in `now`'s timezone
    /// - timezone-offset tolerance (`<= 14h`) when inheriting a `period_start` from another timezone
    /// - NIC reboot/counter wrap without decreasing period totals
    /// - NIC fingerprint change (re-bases raw counters while keeping period totals)
    pub fn update_at<Tz: TimeZone>(
        &mut self,
        current: &NetBytes,
        reset_day: u8,
        iface: &str,
        now: &DateTime<Tz>,
    ) -> (u64, u64) {
        let now_ts = now.timestamp();
        if self.state.interface != iface && !self.state.interface.is_empty() {
            self.state = TrafficState::default();
        }
        let period_start = period_start_ts(now, reset_day);

        if self.state.last_check == 0 {
            self.state.rx_prev = current.rx;
            self.state.tx_prev = current.tx;
            self.state.last_check = now_ts;
            self.state.period_start = period_start;
            iface.clone_into(&mut self.state.interface);
            self.state.source_fp.clone_from(&current.fingerprint);
            if let Some(first) = self.pending_base.as_deref_mut() {
                first.clone_from(&self.state);
            }
            self.dirty = true;
            return (self.state.rx_period, self.state.tx_period);
        }

        let saved_period = if self.state.period_start != 0 {
            self.state.period_start
        } else {
            now.timezone()
                .timestamp_opt(self.state.last_check, 0)
                .single()
                .map_or(0, |dt| period_start_ts(&dt, reset_day))
        };
        let within_tz_tolerance =
            is_within_period_tz_tolerance(saved_period, period_start, self.state.last_check);
        let rolled = period_start != 0
            && saved_period != 0
            && period_start != saved_period
            && !within_tz_tolerance;

        if !current.fingerprint.is_empty()
            && !self.state.source_fp.is_empty()
            && self.state.source_fp != current.fingerprint
        {
            if rolled {
                self.state.rx_period = 0;
                self.state.tx_period = 0;
            }
            self.state.rx_prev = current.rx;
            self.state.tx_prev = current.tx;
            self.state.last_check = now_ts;
            self.state.period_start = period_start;
            iface.clone_into(&mut self.state.interface);
            self.state.source_fp.clone_from(&current.fingerprint);
            self.dirty = true;
            return (self.state.rx_period, self.state.tx_period);
        }

        // Reboot or 64-bit counter reset: current < prev => saturating_sub yields 0 to prevent regression.
        let rx_delta = current.rx.saturating_sub(self.state.rx_prev);
        let tx_delta = current.tx.saturating_sub(self.state.tx_prev);

        if rolled {
            self.state.rx_period = rx_delta;
            self.state.tx_period = tx_delta;
        } else {
            self.state.rx_period = self.state.rx_period.saturating_add(rx_delta);
            self.state.tx_period = self.state.tx_period.saturating_add(tx_delta);
        }

        self.state.rx_prev = current.rx;
        self.state.tx_prev = current.tx;
        self.state.last_check = now_ts;
        self.state.period_start = period_start;
        iface.clone_into(&mut self.state.interface);
        self.state.source_fp.clone_from(&current.fingerprint);
        self.dirty = true;

        (self.state.rx_period, self.state.tx_period)
    }

    /// Applies an explicit server-dispatched or CLI traffic correction in GiB.
    pub fn apply_correction_gb<Tz: TimeZone>(
        &mut self,
        current: &NetBytes,
        reset_day: u8,
        iface: &str,
        rx_gb: f64,
        tx_gb: f64,
        now: &DateTime<Tz>,
    ) -> Result<(), TrafficError> {
        if !rx_gb.is_finite() || rx_gb < 0.0 || !tx_gb.is_finite() || tx_gb < 0.0 {
            return Err(TrafficError::InvalidCorrection(format!(
                "rx_gb={rx_gb}, tx_gb={tx_gb} must be non-negative finite numbers"
            )));
        }
        self.state.rx_prev = current.rx;
        self.state.tx_prev = current.tx;
        self.pending_base = None; // 显式校正替代历史基线
        self.state.rx_period = (rx_gb * GIB_BYTES).round() as u64;
        self.state.tx_period = (tx_gb * GIB_BYTES).round() as u64;
        self.state.last_check = now.timestamp();
        self.state.period_start = period_start_ts(now, reset_day);
        iface.clone_into(&mut self.state.interface);
        self.state.source_fp.clone_from(&current.fingerprint);
        self.dirty = true;
        self.flush()
    }

    /// Atomically flushes state to disk (`.tmp` + `sync_all` + `rename`) if dirty.
    pub fn flush(&mut self) -> Result<(), TrafficError> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(first) = &self.pending_base {
            let saved = Self::open(&self.path)?.state;
            if saved.last_check > 0
                && (saved.interface.is_empty() || first.interface == saved.interface)
                && first.period_start == self.state.period_start
            {
                // 与正常采样一致：跨月只清旧总额，仍计入同一网卡到首样本的差额。
                let same_period = first.period_start == 0
                    || saved.period_start == first.period_start
                    || (saved.period_start == 0 && saved.last_check >= first.period_start)
                    || is_within_period_tz_tolerance(
                        saved.period_start,
                        first.period_start,
                        saved.last_check,
                    );
                if same_period {
                    self.state.rx_period = self.state.rx_period.saturating_add(saved.rx_period);
                    self.state.tx_period = self.state.tx_period.saturating_add(saved.tx_period);
                }
                let same_source = saved.source_fp.is_empty()
                    || first.source_fp.is_empty()
                    || first.source_fp == saved.source_fp;
                if same_source {
                    self.state.rx_period = self
                        .state
                        .rx_period
                        .saturating_add(first.rx_prev.saturating_sub(saved.rx_prev));
                    self.state.tx_period = self
                        .state
                        .tx_period
                        .saturating_add(first.tx_prev.saturating_sub(saved.tx_prev));
                }
            }
            self.pending_base = None;
        }
        let data = serde_json::to_vec_pretty(&self.state)?;
        cfsmx_storage::replace(&self.path, &data)?;
        cfsmx_storage::replace(&backup_path(&self.path), &data)?;
        self.dirty = false;
        Ok(())
    }
}

/// Parses upstream `cf-probe` `traffic.dat` key=value text into [`TrafficState`].
#[must_use]
pub fn parse_legacy_traffic_dat(raw: &str) -> TrafficState {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim(), v.trim().trim_matches('"'));
        }
    }
    TrafficState {
        rx_prev: map.get("RX_PREV").and_then(|s| s.parse().ok()).unwrap_or(0),
        tx_prev: map.get("TX_PREV").and_then(|s| s.parse().ok()).unwrap_or(0),
        rx_period: map
            .get("RX_PERIOD")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        tx_period: map
            .get("TX_PERIOD")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        last_check: map
            .get("LAST_CHECK")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        period_start: map
            .get("PERIOD_START")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        interface: map.get("INTERFACE").copied().unwrap_or_default().to_owned(),
        source_fp: map.get("SOURCE_FP").copied().unwrap_or_default().to_owned(),
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut file = path.as_os_str().to_os_string();
    file.push(".bak");
    PathBuf::from(file)
}

fn load_snapshot(path: &Path) -> Result<Option<TrafficState>, TrafficError> {
    let Some(raw) = cfsmx_storage::read(path)? else {
        return Ok(None);
    };
    if let Ok(state) = serde_json::from_slice::<TrafficState>(&raw) {
        return Ok(Some(state));
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        if ["RX_PERIOD", "TX_PERIOD", "RX_PREV", "TX_PREV", "LAST_CHECK"]
            .iter()
            .all(|field| {
                text.lines().any(|line| {
                    line.split_once('=').is_some_and(|(key, val)| {
                        key.trim() == *field && val.trim().trim_matches('"').parse::<u64>().is_ok()
                    })
                })
            })
        {
            return Ok(Some(parse_legacy_traffic_dat(text)));
        }
    }
    cfsmx_storage::quarantine(path)?;
    tracing::warn!("流量账本损坏，已隔离，若无有效镜像需核对并校正月流量");
    Ok(None)
}

/// Returns true if `saved_period` and `current_period` differ only by a timezone offset
/// (`<= 14h`) while `last_check` falls within the active billing cycle.
#[must_use]
pub fn is_within_period_tz_tolerance(
    saved_period: i64,
    current_period: i64,
    last_check: i64,
) -> bool {
    saved_period > 0
        && current_period > 0
        && (current_period - saved_period).abs() <= PERIOD_START_TZ_TOLERANCE_SECS
        && last_check >= saved_period.min(current_period)
}

/// Normalizes a migrated legacy [`TrafficState`]'s `period_start` to `now`'s timezone when
/// it only differs by a timezone offset (`<= 14h`), preserving all accumulated monthly totals.
pub fn normalize_migrated_period_start<Tz: TimeZone>(
    state: &mut TrafficState,
    reset_day: u8,
    now: &DateTime<Tz>,
) {
    let current_period = period_start_ts(now, reset_day);
    if current_period == 0 {
        return;
    }
    if state.period_start == 0 {
        if state.last_check >= current_period {
            state.period_start = current_period;
        }
        return;
    }
    if is_within_period_tz_tolerance(state.period_start, current_period, state.last_check) {
        state.period_start = current_period;
    }
}

/// Computes the Unix timestamp (seconds) of the start of the active billing cycle
/// in `now`'s timezone (matching upstream Go `cf-probe` `time.Now().Location()`).
#[must_use]
pub fn period_start_ts<Tz: TimeZone>(now: &DateTime<Tz>, reset_day: u8) -> i64 {
    if reset_day == 0 {
        return 0;
    }
    let reset_day = u32::from(reset_day.min(31));
    let tz = now.timezone();
    let this_month = actual_reset_date(&tz, now.year(), now.month(), reset_day, now);
    if now.timestamp() >= this_month.timestamp() {
        return this_month.timestamp();
    }
    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    actual_reset_date(&tz, prev_year, prev_month, reset_day, now).timestamp()
}

fn actual_reset_date<Tz: TimeZone>(
    tz: &Tz,
    year: i32,
    month: u32,
    reset_day: u32,
    fallback: &DateTime<Tz>,
) -> DateTime<Tz> {
    let last_day = last_day_of_month(year, month);
    let date = if reset_day <= last_day {
        NaiveDate::from_ymd_opt(year, month, reset_day)
            .unwrap_or_else(|| NaiveDate::from_ymd_opt(year, month, 1).unwrap_or_default())
    } else {
        let (next_year, next_month) = if month == 12 {
            (year + 1, 1)
        } else {
            (year, month + 1)
        };
        NaiveDate::from_ymd_opt(next_year, next_month, 1).unwrap_or_default()
    };
    resolve_local_midnight(tz, date, fallback)
}

fn resolve_local_midnight<Tz: TimeZone>(
    tz: &Tz,
    date: NaiveDate,
    fallback: &DateTime<Tz>,
) -> DateTime<Tz> {
    let Some(naive) = date.and_hms_opt(0, 0, 0) else {
        return fallback.clone();
    };
    match tz.from_local_datetime(&naive) {
        chrono::LocalResult::Single(dt) | chrono::LocalResult::Ambiguous(dt, _) => return dt,
        chrono::LocalResult::None => {}
    }
    // Spring-forward DST gap at 00:00: step forward until a valid local instant exists (never panic).
    for mins in [60, 120, 180] {
        if let Some(shifted) = naive.checked_add_signed(Duration::minutes(mins)) {
            match tz.from_local_datetime(&shifted) {
                chrono::LocalResult::Single(dt) | chrono::LocalResult::Ambiguous(dt, _) => {
                    return dt;
                }
                chrono::LocalResult::None => {}
            }
        }
    }
    fallback.clone()
}

fn last_day_of_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_year, next_month, 1)
        .and_then(|d| d.pred_opt())
        .map_or(28, |d| d.day())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, Utc};
    use tempfile::tempdir;

    #[test]
    fn delayed_open_matches_normal_collection_across_billing_reset() -> Result<(), TrafficError> {
        let reset = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let counters = |rx, source: &str| NetBytes {
            rx,
            tx: rx * 2,
            fingerprint: source.into(),
        };
        // 覆盖首样本在新账期、重试期间跨月、网卡更换和计数器重置。
        for (offset, raw, source) in [(1, 150, "a"), (-1, 150, "a"), (1, 150, "b"), (1, 5, "a")] {
            let dir = tempdir()?;
            let path = dir.path().join("traffic.json");
            let mut normal = TrafficLedger::open(&path)?;
            normal.update_at(&counters(10, "a"), 1, "", &(reset - Duration::minutes(2)));
            normal.update_at(&counters(100, "a"), 1, "", &(reset - Duration::minutes(1)));
            normal.flush()?;

            std::fs::remove_file(&path)?;
            std::fs::create_dir(&path)?;
            let mut delayed = TrafficLedger::open_for_collection(&path);
            for (seconds, count) in [(offset, raw), (5, raw + 20)] {
                let at = reset + Duration::seconds(seconds);
                let bytes = counters(count, source);
                normal.update_at(&bytes, 1, "", &at);
                delayed.update_at(&bytes, 1, "", &at);
                assert!(delayed.flush().is_err());
            }
            std::fs::remove_dir(&path)?;
            delayed.flush()?;
            assert_eq!(
                delayed.state(),
                normal.state(),
                "首样本相对月界 {offset}s，网卡 {source}"
            );
            assert_eq!(TrafficLedger::open(&path)?.state(), normal.state());
        }
        Ok(())
    }

    #[test]
    fn accumulates_handles_reboot_and_rolls_over_monthly() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("traffic.json");
        let mut ledger = TrafficLedger::open(&path).expect("open");

        let t0 = Utc.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap();
        let n0 = NetBytes {
            rx: 1000,
            tx: 2000,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n0, 15, "", &t0), (0, 0));

        let t1 = Utc.with_ymd_and_hms(2026, 3, 14, 23, 59, 0).unwrap();
        let n1 = NetBytes {
            rx: 5000,
            tx: 8000,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n1, 15, "", &t1), (4000, 6000));

        // Simulate reboot: NIC counters drop back to 100/200 -> period totals do not regress
        let t2 = Utc.with_ymd_and_hms(2026, 3, 14, 23, 59, 30).unwrap();
        let n2 = NetBytes {
            rx: 100,
            tx: 200,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n2, 15, "", &t2), (4000, 6000));

        // Cross reset day (March 15 00:05)
        let t3 = Utc.with_ymd_and_hms(2026, 3, 15, 0, 5, 0).unwrap();
        let n3 = NetBytes {
            rx: 600,
            tx: 900,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n3, 15, "", &t3), (500, 700));

        ledger.flush().expect("flush");
        let reopened = TrafficLedger::open(&path).expect("reopen");
        assert_eq!(reopened.state().rx_period, 500);
        assert_eq!(reopened.state().tx_period, 700);
    }

    #[test]
    fn parses_legacy_traffic_dat_format() {
        let raw = "RX_PREV=12345\nTX_PREV=67890\nRX_PERIOD=5000000\nTX_PERIOD=9000000\nLAST_CHECK=1760000000\nPERIOD_START=1759276800\nINTERFACE=eth0\nSOURCE_FP=eth0\n";
        let st = parse_legacy_traffic_dat(raw);
        assert_eq!(st.rx_prev, 12345);
        assert_eq!(st.tx_period, 9_000_000);
        assert_eq!(st.interface, "eth0");
        assert_eq!(st.source_fp, "eth0");
    }

    #[test]
    fn legacy_hkt_utc_plus_8_traffic_dat_preserves_monthly_totals_without_rollover() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("traffic.json");
        // Realistic non-UTC (UTC+8) legacy cf-probe traffic.dat snapshot:
        // PERIOD_START = 2026-12-01 00:00:00 +08:00 = 1796054400
        let raw = concat!(
            "RX_PREV=50683178873\n",
            "TX_PREV=50450098457\n",
            "RX_PERIOD=50674784116\n",
            "TX_PERIOD=50449931788\n",
            "LAST_CHECK=1798337875\n",
            "PERIOD_START=1796054400\n",
            "INTERFACE=\n"
        );
        let state = parse_legacy_traffic_dat(raw);
        assert_eq!(state.period_start, 1_796_054_400);

        let hkt = FixedOffset::east_opt(8 * 3600).expect("UTC+8");
        let now_hkt = hkt.with_ymd_and_hms(2026, 12, 27, 10, 20, 0).unwrap();
        assert_eq!(period_start_ts(&now_hkt, 1), 1_796_054_400);

        let mut ledger = TrafficLedger::from_state(&path, state);
        let fresh = NetBytes {
            rx: 50_683_391_129,
            tx: 50_450_305_984,
            fingerprint: "eth0".to_owned(),
        };
        let (rx_m, tx_m) = ledger.update_at(&fresh, 1, "", &now_hkt);
        assert_eq!(rx_m, 50_674_784_116 + (50_683_391_129 - 50_683_178_873));
        assert_eq!(tx_m, 50_449_931_788 + (50_450_305_984 - 50_450_098_457));
        assert!(rx_m >= 50_674_784_116);
        assert!(tx_m >= 50_449_931_788);
    }

    #[test]
    fn cross_timezone_tolerance_prevents_false_reset_when_utc_process_loads_utc_plus_8_state() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("traffic.json");
        let legacy_state = TrafficState {
            rx_prev: 50_683_178_873,
            tx_prev: 50_450_098_457,
            rx_period: 50_674_784_116,
            tx_period: 50_449_931_788,
            last_check: 1_798_337_875,
            period_start: 1_796_054_400, // 2026-12-01 00:00:00 +08:00 (28800s ahead of UTC Dec 1)
            interface: String::new(),
            source_fp: String::new(),
        };

        // Running in UTC (offset diff = 28,800s <= 14h tolerance) must NOT wipe monthly totals
        let now_utc = Utc.with_ymd_and_hms(2026, 12, 27, 2, 20, 0).unwrap();
        let utc_dec1 = Utc
            .with_ymd_and_hms(2026, 12, 1, 0, 0, 0)
            .unwrap()
            .timestamp();
        assert_eq!(utc_dec1 - legacy_state.period_start, 28_800);

        let mut ledger = TrafficLedger::from_state(&path, legacy_state);
        let fresh = NetBytes {
            rx: 50_683_278_873,
            tx: 50_450_198_457,
            fingerprint: "eth0".to_owned(),
        };
        let (rx_m, tx_m) = ledger.update_at(&fresh, 1, "", &now_utc);
        assert_eq!(rx_m, 50_674_784_116 + 100_000);
        assert_eq!(tx_m, 50_449_931_788 + 100_000);
        assert_eq!(ledger.state().period_start, utc_dec1);

        // Real rollover on Jan 1 (> 30 days later) MUST still reset monthly totals cleanly
        let next_month_utc = Utc.with_ymd_and_hms(2027, 1, 1, 0, 5, 0).unwrap();
        let jan_net = NetBytes {
            rx: 50_683_280_873,
            tx: 50_450_201_457,
            fingerprint: "eth0".to_owned(),
        };
        let (rx_jan, tx_jan) = ledger.update_at(&jan_net, 1, "", &next_month_utc);
        assert_eq!(rx_jan, 2_000);
        assert_eq!(tx_jan, 3_000);
    }

    #[test]
    fn utc_minus_8_and_february_reset_day_31_clamping() {
        let pst = FixedOffset::west_opt(8 * 3600).expect("UTC-8");

        // Non-leap year Feb 2026: reset_day=31 clamps to Mar 1 in actual_reset_date,
        // so on Feb 20 2026 the active cycle started on Jan 31 00:00:00 -08:00.
        let feb_non_leap = pst.with_ymd_and_hms(2026, 2, 20, 12, 0, 0).unwrap();
        let expected_jan31 = pst
            .with_ymd_and_hms(2026, 1, 31, 0, 0, 0)
            .unwrap()
            .timestamp();
        assert_eq!(period_start_ts(&feb_non_leap, 31), expected_jan31);

        // Leap year Feb 2028: Feb has 29 days, so reset_day=29 rolls on Feb 29 00:00:00 -08:00,
        // while reset_day=31 clamps to Mar 1 (so Feb 29 still belongs to Jan 31 cycle).
        let feb29_leap = pst.with_ymd_and_hms(2028, 2, 29, 1, 0, 0).unwrap();
        let expected_feb29 = pst
            .with_ymd_and_hms(2028, 2, 29, 0, 0, 0)
            .unwrap()
            .timestamp();
        let expected_jan31_2028 = pst
            .with_ymd_and_hms(2028, 1, 31, 0, 0, 0)
            .unwrap()
            .timestamp();
        assert_eq!(period_start_ts(&feb29_leap, 29), expected_feb29);
        assert_eq!(period_start_ts(&feb29_leap, 31), expected_jan31_2028);

        // Mar 1 00:05 -08:00 with reset_day=31 crosses the clamped Feb->Mar 1 boundary
        let mar1_leap = pst.with_ymd_and_hms(2028, 3, 1, 0, 5, 0).unwrap();
        let expected_mar1 = pst
            .with_ymd_and_hms(2028, 3, 1, 0, 0, 0)
            .unwrap()
            .timestamp();
        assert_eq!(period_start_ts(&mar1_leap, 31), expected_mar1);
    }
}
