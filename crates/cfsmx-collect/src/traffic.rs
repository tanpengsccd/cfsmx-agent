//! Atomic monthly traffic ledger compatible with legacy `cf-probe` `traffic.dat`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::system::NetBytes;

const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;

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
}

impl TrafficLedger {
    /// Opens or initializes a traffic ledger at `path`.
    /// If `path` does not exist yet but a legacy `traffic.dat` exists alongside it, imports it automatically.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, TrafficError> {
        let path = path.into();
        let state = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            if raw.trim_start().starts_with('{') {
                serde_json::from_str(&raw).unwrap_or_default()
            } else {
                parse_legacy_traffic_dat(&raw)
            }
        } else {
            TrafficState::default()
        };
        Ok(Self {
            path,
            state,
            dirty: false,
        })
    }

    /// Creates a ledger directly from an imported [`TrafficState`] and marks it dirty.
    #[must_use]
    pub fn from_state(path: impl Into<PathBuf>, state: TrafficState) -> Self {
        Self {
            path: path.into(),
            state,
            dirty: true,
        }
    }

    /// Returns a read-only view of the current state.
    #[must_use]
    pub const fn state(&self) -> &TrafficState {
        &self.state
    }

    /// Updates monthly counters from fresh interface counters at `now`, handling:
    /// - billing-cycle rollover based on `reset_day` (`0` = never reset, `1..=31`)
    /// - NIC reboot/counter wrap without decreasing period totals
    /// - NIC fingerprint change (re-bases raw counters while keeping period totals)
    pub fn update_at(
        &mut self,
        current: &NetBytes,
        reset_day: u8,
        iface: &str,
        now: DateTime<Utc>,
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
            self.dirty = true;
            return (self.state.rx_period, self.state.tx_period);
        }

        let saved_period = if self.state.period_start != 0 {
            self.state.period_start
        } else {
            Utc.timestamp_opt(self.state.last_check, 0)
                .single()
                .map_or(0, |dt| period_start_ts(dt, reset_day))
        };
        let rolled = period_start != 0 && saved_period != 0 && period_start != saved_period;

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
    pub fn apply_correction_gb(
        &mut self,
        current: &NetBytes,
        reset_day: u8,
        iface: &str,
        rx_gb: f64,
        tx_gb: f64,
        now: DateTime<Utc>,
    ) -> Result<(), TrafficError> {
        if !rx_gb.is_finite() || rx_gb < 0.0 || !tx_gb.is_finite() || tx_gb < 0.0 {
            return Err(TrafficError::InvalidCorrection(format!(
                "rx_gb={rx_gb}, tx_gb={tx_gb} must be non-negative finite numbers"
            )));
        }
        self.state.rx_prev = current.rx;
        self.state.tx_prev = current.tx;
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
        write_atomic_json(&self.path, &self.state)?;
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

fn write_atomic_json(path: &Path, state: &TrafficState) -> Result<(), TrafficError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(state)?;
    {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&data)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Computes the Unix timestamp (seconds) of the start of the active billing cycle.
#[must_use]
pub fn period_start_ts(now: DateTime<Utc>, reset_day: u8) -> i64 {
    if reset_day == 0 {
        return 0;
    }
    let reset_day = u32::from(reset_day.min(31));
    let this_month = actual_reset_date(now.year(), now.month(), reset_day);
    if now >= this_month {
        return this_month.timestamp();
    }
    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    actual_reset_date(prev_year, prev_month, reset_day).timestamp()
}

fn actual_reset_date(year: i32, month: u32, reset_day: u32) -> DateTime<Utc> {
    let last_day = last_day_of_month(year, month);
    if reset_day <= last_day {
        let date = NaiveDate::from_ymd_opt(year, month, reset_day)
            .unwrap_or_else(|| NaiveDate::from_ymd_opt(year, month, 1).unwrap_or_default());
        return date
            .and_hms_opt(0, 0, 0)
            .map_or_else(Utc::now, |dt| dt.and_utc());
    }
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let date = NaiveDate::from_ymd_opt(next_year, next_month, 1).unwrap_or_default();
    date.and_hms_opt(0, 0, 0)
        .map_or_else(Utc::now, |dt| dt.and_utc())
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
    use tempfile::tempdir;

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
        assert_eq!(ledger.update_at(&n0, 15, "", t0), (0, 0));

        let t1 = Utc.with_ymd_and_hms(2026, 3, 14, 23, 59, 0).unwrap();
        let n1 = NetBytes {
            rx: 5000,
            tx: 8000,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n1, 15, "", t1), (4000, 6000));

        // Simulate reboot: NIC counters drop back to 100/200 -> period totals do not regress
        let t2 = Utc.with_ymd_and_hms(2026, 3, 14, 23, 59, 30).unwrap();
        let n2 = NetBytes {
            rx: 100,
            tx: 200,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n2, 15, "", t2), (4000, 6000));

        // Cross reset day (March 15 00:05)
        let t3 = Utc.with_ymd_and_hms(2026, 3, 15, 0, 5, 0).unwrap();
        let n3 = NetBytes {
            rx: 600,
            tx: 900,
            fingerprint: "eth0".to_owned(),
        };
        assert_eq!(ledger.update_at(&n3, 15, "", t3), (500, 700));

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
}
