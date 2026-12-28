//! Atomic monthly traffic ledger compatible with legacy `cf-probe` `traffic.dat`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::system::NetBytes;

const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;
/// 仅为旧版调用方保留。账本滚转使用本地账期日期，不再使用秒差。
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

impl TrafficState {
    fn has_period_bytes(&self) -> bool {
        self.rx_period != 0 || self.tx_period != 0
    }

    fn add_period(&mut self, rx: u64, tx: u64) {
        self.rx_period = self.rx_period.saturating_add(rx);
        self.tx_period = self.tx_period.saturating_add(tx);
    }

    fn counter_delta(&self, rx: u64, tx: u64) -> (u64, u64) {
        if rx < self.rx_prev || tx < self.tx_prev {
            tracing::warn!("网卡计数器回绕或重置，无法还原中断期间未持久化的流量，请核对月累计");
        }
        (
            rx.saturating_sub(self.rx_prev),
            tx.saturating_sub(self.tx_prev),
        )
    }
}

// 日期表示当地实际计费日，不能用两次午夜的 UTC 秒差判定是否换月。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Cycle {
    date: NaiveDate,
    reset_day: u8,
}

impl Cycle {
    fn at<Tz: TimeZone>(now: &DateTime<Tz>, reset_day: u8) -> (Option<Self>, i64) {
        if reset_day == 0 {
            return (None, 0);
        }
        let start = period_start(now, reset_day);
        (
            Some(Self {
                date: start.date_naive(),
                reset_day: reset_day.min(31),
            }),
            start.timestamp(),
        )
    }

    // 旧格式没有时区。只接受能够唯一还原为该月计费日的本地午夜。
    fn infer(state: &TrafficState, reset_day: u8) -> Option<Self> {
        if state.period_start <= 0 || state.last_check < state.period_start {
            return None;
        }
        let utc = DateTime::from_timestamp(state.period_start, 0)?.date_naive();
        let mut dates = [utc, utc.succ_opt()?].into_iter().filter(|date| {
            let day = u32::from(reset_day);
            let matches = date.day() == day
                || (date.day() == 1 && date.pred_opt().is_some_and(|prev| prev.day() < day));
            // 还原 UTC−12 到 UTC+14 的午夜，兼容午夜夏令时缺口向后顺延。
            matches
                && date.and_hms_opt(0, 0, 0).is_some_and(|midnight| {
                    (-14 * 3600..=15 * 3600)
                        .contains(&(state.period_start - midnight.and_utc().timestamp()))
                })
        });
        let date = dates.next()?;
        dates.next().is_none().then_some(Self { date, reset_day })
    }
}

// 旧程序仍可直接读取顶层 TrafficState 字段。
#[derive(Debug, Default, Serialize, Deserialize)]
struct Snapshot {
    #[serde(flatten)]
    state: TrafficState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cycle: Option<Cycle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unresolved: Option<Box<TrafficState>>,
}

// 只有首个重置日连续生效期间的滚转可能被磁盘上更晚的本地账期抵消。
#[derive(Debug, Default, PartialEq, Eq)]
enum PendingPhase {
    #[default]
    Original,
    // 改日时只比较新月界和上次采样时间，此后是否滚转已与磁盘账期无关。
    Reconfigured,
    // 改日后发生滚转或换了网卡过滤条件，首样本不再影响本期累计。
    Cleared,
}

// 故障期间按当次配置正常累加，只保留恢复首样本及判断其影响所需的定长摘要。
#[derive(Debug, Default)]
struct PendingRead {
    first: TrafficState,
    cycle: Option<Cycle>,
    phase: PendingPhase,
    last_roll: Option<NaiveDate>,
    before_reset: (u64, u64),
    // 从不重置切回按月时，旧账未读回前不能断定前一份累计是否为空。
    unresolved: Option<Box<TrafficState>>,
}

impl PendingRead {
    fn observe(&mut self, current: Option<Cycle>, rolled: bool, state: &TrafficState) {
        if self.phase == PendingPhase::Original
            && self.cycle.map(|c| c.reset_day) != current.map(|c| c.reset_day)
        {
            self.phase = PendingPhase::Reconfigured;
        }
        if rolled {
            if self.phase == PendingPhase::Original {
                self.last_roll = current.map(|c| c.date);
                self.before_reset.0 = self.before_reset.0.saturating_add(state.rx_period);
                self.before_reset.1 = self.before_reset.1.saturating_add(state.tx_period);
            } else {
                self.phase = PendingPhase::Cleared;
            }
        }
    }
}

/// Monthly traffic ledger with atomic durability (`.tmp` + `sync_all` + `rename`).
#[derive(Debug)]
pub struct TrafficLedger {
    path: PathBuf,
    state: TrafficState,
    dirty: bool,
    // 旧账暂不可读时禁止覆盖主镜。
    pending_base: Option<Box<PendingRead>>,
    cycle: Option<Cycle>,
    unresolved: Option<Box<TrafficState>>,
}

impl TrafficLedger {
    /// 优先读取主账本。只有主文件丢失或损坏时才使用上次同步的镜像。
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, TrafficError> {
        let path = path.into();
        let backup = backup_path(&path);
        let mut dirty = false;
        let snapshot = if let Some(primary) = load_snapshot(&path)? {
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
            Snapshot::default()
        };
        Ok(Self {
            path,
            state: snapshot.state,
            cycle: snapshot.cycle,
            unresolved: snapshot.unresolved,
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
                cycle: None,
                unresolved: None,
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
            cycle: None,
            unresolved: None,
        }
    }

    /// Returns a read-only view of the current state.
    #[must_use]
    pub const fn state(&self) -> &TrafficState {
        &self.state
    }

    /// 可上报的累计值。尚未读回旧账时，内存增量只供合账使用。
    /// 写盘失败不会使已知的内存累计失效。
    #[must_use]
    pub fn monthly_totals(&self) -> Option<(u64, u64)> {
        self.pending_base
            .is_none()
            .then_some((self.state.rx_period, self.state.tx_period))
    }

    // 回拨时保留已进入的较新账期，避免本地时钟追上后重复清零。
    fn reconcile(&mut self, previous: &TrafficState, cycle: Option<Cycle>) -> bool {
        let Some(current) = self.cycle else {
            return false;
        };
        let Some(old) = cycle.or_else(|| Cycle::infer(previous, current.reset_day)) else {
            if previous.has_period_bytes() {
                tracing::warn!("无法还原旧账期，保留累计值和 unresolved 快照，请核对后校正");
            }
            if let Some(base) = self
                .pending_base
                .as_deref_mut()
                .filter(|base| previous.last_check != 0 && base.phase != PendingPhase::Cleared)
            {
                base.unresolved = Some(Box::new(previous.clone()));
            } else if previous.has_period_bytes() {
                self.unresolved = Some(Box::new(previous.clone()));
            }
            return false;
        };
        if old.reset_day != current.reset_day {
            return self.state.period_start > previous.last_check;
        }
        if old.date > current.date {
            self.cycle = Some(old);
            self.state.period_start = previous.period_start;
        }
        old.date < current.date
    }

    /// 返回内部记账值，可能仅含暂计增量。对外上报请在重试后取 [`Self::monthly_totals`]。
    ///
    /// Updates monthly counters from fresh interface counters at `now`, handling:
    /// - billing-cycle rollover based on `reset_day` (`0` = never reset, `1..=31`) in `now`'s timezone
    /// - civil billing dates across timezone changes and restarts
    /// - NIC reboot/counter wrap without decreasing period totals
    /// - NIC fingerprint change (re-bases raw counters while keeping period totals)
    pub fn update_at<Tz: TimeZone>(
        &mut self,
        current: &NetBytes,
        reset_day: u8,
        iface: &str,
        now: &DateTime<Tz>,
    ) -> (u64, u64) {
        self.update_in_cycle(current, iface, now.timestamp(), Cycle::at(now, reset_day))
    }

    fn update_in_cycle(
        &mut self,
        current: &NetBytes,
        iface: &str,
        now_ts: i64,
        (cycle, start): (Option<Cycle>, i64),
    ) -> (u64, u64) {
        if self.state.interface != iface && !self.state.interface.is_empty() {
            self.state = TrafficState::default();
            self.cycle = None;
            if let Some(base) = self.pending_base.as_deref_mut() {
                base.phase = PendingPhase::Cleared;
            }
        }
        let previous_cycle = self.cycle;
        let previous = (cycle != previous_cycle && cycle.is_some()).then(|| self.state.clone());
        self.cycle = cycle;
        self.state.period_start = start;
        let rolled = previous.is_some_and(|state| self.reconcile(&state, previous_cycle));
        if self.state.last_check == 0 {
            self.state.rx_prev = current.rx;
            self.state.tx_prev = current.tx;
            self.state.last_check = now_ts;
            iface.clone_into(&mut self.state.interface);
            self.state.source_fp.clone_from(&current.fingerprint);
            if let Some(base) = self
                .pending_base
                .as_deref_mut()
                .filter(|base| base.phase == PendingPhase::Original)
            {
                base.first.clone_from(&self.state);
                base.cycle = self.cycle;
            }
            self.dirty = true;
            return (self.state.rx_period, self.state.tx_period);
        }
        if let Some(base) = self.pending_base.as_deref_mut() {
            base.observe(self.cycle, rolled, &self.state);
        }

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
            iface.clone_into(&mut self.state.interface);
            self.state.source_fp.clone_from(&current.fingerprint);
            self.dirty = true;
            return (self.state.rx_period, self.state.tx_period);
        }

        let (rx_delta, tx_delta) = self.state.counter_delta(current.rx, current.tx);

        if rolled {
            self.state.rx_period = rx_delta;
            self.state.tx_period = tx_delta;
        } else {
            self.state.add_period(rx_delta, tx_delta);
        }

        self.state.rx_prev = current.rx;
        self.state.tx_prev = current.tx;
        self.state.last_check = now_ts;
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
        (self.cycle, self.state.period_start) = Cycle::at(now, reset_day);
        self.state.rx_period = (rx_gb * GIB_BYTES).round() as u64;
        self.state.tx_period = (tx_gb * GIB_BYTES).round() as u64;
        self.state.last_check = now.timestamp();
        iface.clone_into(&mut self.state.interface);
        self.state.source_fp.clone_from(&current.fingerprint);
        self.dirty = true;
        self.flush()
    }

    fn merge_after_read(&mut self, mut loaded: Self, base: PendingRead) {
        // 用首样本当时的实际月界重放一次，复用正常启动的旧账推断、网卡和计数器规则。
        let first = base.first;
        loaded.update_in_cycle(
            &NetBytes {
                rx: first.rx_prev,
                tx: first.tx_prev,
                fingerprint: first.source_fp,
            },
            &first.interface,
            first.last_check,
            (base.cycle, first.period_start),
        );
        // 同一重置日下账期单调前进。若已追过磁盘账期，最后一次真实月界会清掉此前全部增量。
        let date = loaded.cycle.map(|c| c.date);
        let (rx, tx) = if base.last_roll > date {
            (0, 0)
        } else {
            (
                loaded.state.rx_period.saturating_add(base.before_reset.0),
                loaded.state.tx_period.saturating_add(base.before_reset.1),
            )
        };
        if base.phase != PendingPhase::Cleared {
            self.state.add_period(rx, tx);
        }
        if base.phase == PendingPhase::Original && date > self.cycle.map(|c| c.date) {
            self.cycle = loaded.cycle;
            self.state.period_start = loaded.state.period_start;
        }
        if let Some(mut previous) = base.unresolved {
            if !previous.has_period_bytes() && (rx != 0 || tx != 0) {
                tracing::warn!("恢复旧账后发现无法还原的账期，保留 unresolved 快照，请核对后校正");
            }
            previous.add_period(rx, tx);
            if previous.has_period_bytes() {
                loaded.unresolved = Some(previous);
            }
        }
        if self.unresolved.is_none() {
            self.unresolved = loaded.unresolved;
        }
    }

    /// Atomically flushes state to disk (`.tmp` + `sync_all` + `rename`) if dirty.
    pub fn flush(&mut self) -> Result<(), TrafficError> {
        if !self.dirty {
            return Ok(());
        }
        if self.pending_base.is_some() {
            let loaded = Self::open(&self.path)?;
            if let Some(base) = self.pending_base.take() {
                self.merge_after_read(loaded, *base);
            }
        }
        let data = serde_json::to_vec_pretty(&Snapshot {
            state: self.state.clone(),
            cycle: self.cycle,
            unresolved: self.unresolved.clone(),
        })?;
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

fn load_snapshot(path: &Path) -> Result<Option<Snapshot>, TrafficError> {
    let Some(raw) = cfsmx_storage::read(path)? else {
        return Ok(None);
    };
    if let Ok(state) = serde_json::from_slice::<Snapshot>(&raw) {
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
            return Ok(Some(Snapshot {
                state: parse_legacy_traffic_dat(text),
                ..Snapshot::default()
            }));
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

/// 只有能够确认属于当前账期时，才将旧账期起点转换为本地时间。
pub fn normalize_migrated_period_start<Tz: TimeZone>(
    state: &mut TrafficState,
    reset_day: u8,
    now: &DateTime<Tz>,
) {
    if let (Some(cycle), start) = Cycle::at(now, reset_day) {
        if start <= state.last_check && Cycle::infer(state, cycle.reset_day) == Some(cycle) {
            state.period_start = start;
        }
    }
}

/// Computes the Unix timestamp (seconds) of the start of the active billing cycle
/// in `now`'s timezone (matching upstream Go `cf-probe` `time.Now().Location()`).
#[must_use]
pub fn period_start_ts<Tz: TimeZone>(now: &DateTime<Tz>, reset_day: u8) -> i64 {
    if reset_day == 0 {
        return 0;
    }
    period_start(now, reset_day).timestamp()
}

fn period_start<Tz: TimeZone>(now: &DateTime<Tz>, reset_day: u8) -> DateTime<Tz> {
    let reset_day = u32::from(reset_day.min(31));
    let tz = now.timezone();
    let this_month = actual_reset_date(&tz, now.year(), now.month(), reset_day, now);
    if now.timestamp() >= this_month.timestamp() {
        return this_month;
    }
    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    actual_reset_date(&tz, prev_year, prev_month, reset_day, now)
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
    for mins in 1..=180 {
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

    fn meter(rx: u64) -> NetBytes {
        NetBytes {
            rx,
            tx: rx.saturating_mul(2),
            fingerprint: "demo".into(),
        }
    }

    #[test]
    fn legacy_json_and_dat_cross_large_offsets_in_both_directions() -> Result<(), TrafficError> {
        let at = Utc.with_ymd_and_hms(2028, 3, 8, 10, 0, 0).unwrap();
        for (a, b) in [(-12, 14), (14, -12), (-8, 8), (8, -8)] {
            let old = at.with_timezone(&FixedOffset::east_opt(a * 3600).unwrap());
            let new = (at + Duration::minutes(1))
                .with_timezone(&FixedOffset::east_opt(b * 3600).unwrap());
            for day in [1, 7, 31] {
                let dir = tempdir()?;
                let path = dir.path().join("traffic.json");
                let start = period_start_ts(&old, day);
                let raw = format!("RX_PREV=110\nTX_PREV=220\nRX_PERIOD=100\nTX_PERIOD=200\nLAST_CHECK={}\nPERIOD_START={start}\n", old.timestamp());
                let json = serde_json::to_vec(&parse_legacy_traffic_dat(&raw))?;
                for snapshot in [json, raw.into_bytes()] {
                    std::fs::write(&path, snapshot)?;
                    let mut ledger = TrafficLedger::open(&path)?;
                    assert_eq!(ledger.update_at(&meter(130), day, "", &new), (120, 240));
                    ledger.flush()?;
                    let saved = load_snapshot(&path)?.unwrap();
                    assert!(saved.unresolved.is_none());
                    assert_eq!(saved.cycle, Cycle::at(&new, day).0);
                    assert_eq!(
                        TrafficLedger::open(&path)?.update_at(&meter(131), day, "", &new),
                        (121, 242)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn civil_midnight_rolls_once_even_after_clock_rollback_and_counter_reset(
    ) -> Result<(), TrafficError> {
        for (year, month, date, day) in [
            (2028, 2, 29, 29),
            (2027, 3, 1, 29),
            (2028, 3, 1, 31),
            (2027, 5, 1, 31),
            (2028, 3, 31, 31),
            (2027, 1, 15, 15),
        ] {
            let dir = tempdir()?;
            let path = dir.path().join("traffic.json");
            let east = FixedOffset::east_opt(14 * 3600).unwrap();
            let west = FixedOffset::west_opt(12 * 3600).unwrap();
            let boundary = east.with_ymd_and_hms(year, month, date, 0, 0, 0).unwrap();
            let mut ledger = TrafficLedger::open(&path)?;
            ledger.update_at(&meter(10), day, "", &(boundary - Duration::minutes(1)));
            assert_eq!(
                ledger.update_at(&meter(110), day, "", &(boundary - Duration::seconds(1))),
                (100, 200)
            );
            ledger.flush()?;
            let mut ledger = TrafficLedger::open(&path)?;
            assert_eq!(ledger.update_at(&meter(130), day, "", &boundary), (20, 40));
            let rollback = (boundary + Duration::minutes(1)).with_timezone(&west);
            assert_eq!(ledger.update_at(&meter(140), day, "", &rollback), (30, 60));
            ledger.flush()?;
            let mut ledger = TrafficLedger::open(&path)?;
            let catch_up = boundary.with_timezone(&west) + Duration::hours(26);
            assert_eq!(ledger.update_at(&meter(150), day, "", &catch_up), (40, 80));
            assert_eq!(ledger.update_at(&meter(2), day, "", &catch_up), (40, 80));
            assert_eq!(ledger.update_at(&meter(7), day, "", &catch_up), (45, 90));
        }
        Ok(())
    }

    #[test]
    fn temporarily_unreadable_during_a_timezone_rollback_keeps_the_saved_cycle(
    ) -> Result<(), TrafficError> {
        let dir = tempdir()?;
        let path = dir.path().join("traffic.json");
        let east = FixedOffset::east_opt(8 * 3600).unwrap();
        let west = FixedOffset::west_opt(8 * 3600).unwrap();
        let tick = east.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let mut normal = TrafficLedger::open(&path)?;
        normal.update_at(&meter(10), 1, "", &tick);
        normal.update_at(&meter(110), 1, "", &(tick + Duration::minutes(1)));
        normal.flush()?;
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        let mut delayed = TrafficLedger::open_for_collection(&path);
        for (count, hours) in [(120, 1), (130, 2), (140, 16)] {
            let local = (tick + Duration::hours(hours)).with_timezone(&west);
            normal.update_at(&meter(count), 1, "", &local);
            delayed.update_at(&meter(count), 1, "", &local);
            assert!(delayed.flush().is_err());
        }
        std::fs::remove_dir(&path)?;
        delayed.flush()?;
        assert_eq!(delayed.state(), normal.state());
        assert_eq!(TrafficLedger::open(&path)?.state().rx_period, 130);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dst_changes_and_midnight_gaps_use_local_calendar_dates() -> Result<(), TrafficError> {
        use chrono::Local;
        if std::env::var_os("CFSMX_DST_CHILD").is_none() {
            for zone in ["America/New_York", "America/Santiago"] {
                let result = std::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "traffic::tests::dst_changes_and_midnight_gaps_use_local_calendar_dates",
                    ])
                    .env("CFSMX_DST_CHILD", zone)
                    .env("TZ", zone)
                    .status()?;
                assert!(result.success());
            }
            return Ok(());
        }
        let dir = tempdir()?;
        let mut ledger = TrafficLedger::open(dir.path().join("traffic.json"))?;
        if std::env::var("CFSMX_DST_CHILD").unwrap() == "America/Santiago" {
            let before = Local.with_ymd_and_hms(2024, 9, 7, 23, 59, 59).unwrap();
            let next = before + Duration::seconds(1);
            assert_eq!(period_start_ts(&next, 8), next.timestamp());
            ledger.update_at(&meter(10), 8, "", &before);
            ledger.update_at(&meter(110), 8, "", &before);
            assert_eq!(ledger.update_at(&meter(130), 8, "", &next), (20, 40));
        } else {
            for (month, day, hour) in [(3, 10, 6), (11, 3, 5)] {
                let before = Utc
                    .with_ymd_and_hms(2024, month, day, hour, 59, 59)
                    .unwrap()
                    .with_timezone(&Local);
                let next = before + Duration::seconds(1);
                assert_ne!(before.offset(), next.offset());
                ledger.update_at(&meter(10), 1, "", &before);
                ledger.update_at(&meter(110), 1, "", &before);
                assert_eq!(ledger.update_at(&meter(130), 1, "", &next), (120, 240));
            }
        }
        Ok(())
    }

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
    fn delayed_legacy_mirror_matches_every_prefix_across_multiple_resets(
    ) -> Result<(), TrafficError> {
        let east = FixedOffset::east_opt(14 * 3600).unwrap();
        let west = FixedOffset::west_opt(12 * 3600).unwrap();
        let tick = east.with_ymd_and_hms(2027, 3, 1, 0, 0, 0).unwrap();
        for day in [29, 30, 31] {
            let dir = tempdir()?;
            let path = dir.path().join("traffic.json");
            let mut seed = TrafficLedger::open(&path)?;
            seed.update_at(&meter(10), day, "a", &tick);
            seed.update_at(&meter(110), day, "a", &(tick + Duration::minutes(1)));
            let legacy = serde_json::to_vec(seed.state())?;
            // 日期线回拨后追平短月月界，改日、关闭再恢复月结、复位计数器，随后跨多个月并切回原网卡。
            let samples = [
                (1, day, 120, "a"),
                (2, day, 130, "a"),
                (26, day, 140, "a"),
                (27, 1, 150, "a"),
                (28, 0, 2, "a"),
                (29, day, 9, "a"),
                (32 * 24, day, 19, "a"),
                (65 * 24, day, 40, "a"),
                (66 * 24, 1, 55, "a"),
                (67 * 24, 1, 70, "b"),
                (68 * 24, day, 90, "a"),
                (69 * 24, day, 95, "a"),
            ];
            for end in 1..=samples.len() {
                let mut normal = TrafficLedger::from_state(&path, seed.state().clone());
                std::fs::create_dir(&path)?;
                std::fs::write(backup_path(&path), &legacy)?;
                let mut delayed = TrafficLedger::open_for_collection(&path);
                for &(hours, reset, rx, iface) in &samples[..end] {
                    let now = (tick + Duration::hours(hours)).with_timezone(&west);
                    normal.update_at(&meter(rx), reset, iface, &now);
                    delayed.update_at(&meter(rx), reset, iface, &now);
                    assert!(delayed.flush().is_err());
                }
                std::fs::remove_dir(&path)?;
                delayed.flush()?;
                let saved = TrafficLedger::open(&path)?;
                assert_eq!(saved.state, normal.state, "重置日 {day}，前 {end} 次");
                assert_eq!(saved.cycle, normal.cycle);
                assert_eq!(saved.unresolved, normal.unresolved);
                assert_eq!(std::fs::read(&path)?, std::fs::read(backup_path(&path))?);
                std::fs::remove_file(&path)?;
            }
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
