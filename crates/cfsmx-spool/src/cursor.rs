//! Atomic cursor persistence tracking successfully backfilled timestamps.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cfsmx_protocol::BackfillPoint;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::store::SpoolError;

pub(crate) const DAY_MS: i64 = 86_400_000;
/// 面板接受的最长日汇总窗口，保留日界余量。
pub(crate) const DAILY_WINDOW_DAYS: i64 = 366;
const SLOT_MS: i64 = 300_000;

/// 每个 UTC 日用 5 个 u64 记录 288 个五分钟位置。非整五分钟的自定义桶单独精确保存。
fn slot(ts: i64) -> Option<(i64, usize, u64)> {
    if ts % SLOT_MS != 0 {
        return None;
    }
    let index = ts.rem_euclid(DAY_MS) / SLOT_MS;
    Some((
        ts.div_euclid(DAY_MS),
        (index / 64) as usize,
        1 << (index % 64),
    ))
}

/// 按面板幂等键追踪回执。高水位保留给诊断和旧版，两个已确认键之间可能有缺口。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillCursor {
    /// Highest `bucket_ts` (ms) acknowledged for `tier = "history"`.
    pub last_history_bucket_ts: i64,
    /// Highest `bucket_ts` (ms) acknowledged for `tier = "daily_rollup"`.
    pub last_daily_rollup_ts: i64,
    #[serde(default)]
    history: BTreeMap<i64, [u64; 5]>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    custom_history: BTreeSet<i64>,
    #[serde(default)]
    daily: BTreeSet<i64>,
}

impl BackfillCursor {
    pub(crate) fn has_history(&self, ts: i64) -> bool {
        match slot(ts) {
            Some((day, word, bit)) => self
                .history
                .get(&day)
                .is_some_and(|bits| bits[word] & bit != 0),
            None => self.custom_history.contains(&ts),
        }
    }

    pub(crate) fn has_daily(&self, ts: i64) -> bool {
        self.daily.contains(&ts)
    }

    fn record_history(&mut self, ts: i64) {
        self.last_history_bucket_ts = self.last_history_bucket_ts.max(ts);
        if let Some((day, word, bit)) = slot(ts) {
            self.history.entry(day).or_default()[word] |= bit;
        } else {
            self.custom_history.insert(ts);
        }
    }

    fn record_daily(&mut self, ts: i64) {
        self.last_daily_rollup_ts = self.last_daily_rollup_ts.max(ts);
        self.daily.insert(ts);
    }
}

/// Atomic disk store for `cursor.json`.
#[derive(Debug)]
pub struct CursorStore {
    path: PathBuf,
    cursor: Arc<BackfillCursor>,
}

impl CursorStore {
    /// Loads `cursor.json` from `dir` or initializes a zero cursor if absent/corrupt.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SpoolError> {
        let path = dir.as_ref().join("cursor.json");
        let mut cursor = match cfsmx_storage::read(&path)? {
            Some(raw) => match serde_json::from_slice::<BackfillCursor>(&raw) {
                Ok(value)
                    if value.last_history_bucket_ts >= 0 && value.last_daily_rollup_ts >= 0 =>
                {
                    value
                }
                _ => {
                    cfsmx_storage::quarantine(&path)?;
                    tracing::warn!("补传游标损坏，已隔离并从保留分片幂等重放");
                    BackfillCursor::default()
                }
            },
            None => BackfillCursor::default(),
        };
        // 旧游标只证明两个最高键。其余保留桶首次逐批核对，不能猜测缺口已经成功。
        if cursor.last_history_bucket_ts > 0 {
            cursor.record_history(cursor.last_history_bucket_ts);
        }
        if cursor.last_daily_rollup_ts > 0 {
            cursor.record_daily(cursor.last_daily_rollup_ts);
        }
        Ok(Self {
            path,
            cursor: Arc::new(cursor),
        })
    }

    /// 只接受同一个物理命名空间下的分片与游标。
    #[must_use]
    pub fn belongs_to(&self, dir: &Path) -> bool {
        self.path.parent() == Some(dir)
    }

    /// Returns the current cursor snapshot.
    #[must_use]
    pub fn current(&self) -> &BackfillCursor {
        &self.cursor
    }

    /// 后台扫描共用只读快照，空闲轮询不复制全年回执。
    #[must_use]
    pub fn snapshot(&self) -> Arc<BackfillCursor> {
        Arc::clone(&self.cursor)
    }

    /// 仅在整批回执通过校验后调用。一次原子替换保存所有已发送键及单调高水位。
    pub fn acknowledge(
        &mut self,
        points: &[BackfillPoint],
        now: DateTime<Utc>,
    ) -> Result<(), SpoolError> {
        let mut next = self.current().clone();
        for point in points {
            match point {
                BackfillPoint::History(bucket) => next.record_history(bucket.bucket_ts),
                BackfillPoint::DailyRollup(bucket) => next.record_daily(bucket.bucket_ts),
            }
        }
        // 与面板最长日窗口一致。回拨时保留未来的确认键，回正后仍可去重。
        let cutoff = now.timestamp_millis().div_euclid(DAY_MS) - DAILY_WINDOW_DAYS;
        let high_day = next.last_history_bucket_ts.div_euclid(DAY_MS);
        next.history
            .retain(|&day, _| day >= cutoff || day == high_day);
        next.custom_history
            .retain(|&ts| ts >= cutoff * DAY_MS || ts == next.last_history_bucket_ts);
        next.daily
            .retain(|&ts| ts >= cutoff * DAY_MS || ts == next.last_daily_rollup_ts);
        self.commit(next)
    }

    /// 确认单个历史桶，补齐旧键也不会回退高水位。
    pub fn advance_history(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > 0 && !self.cursor.has_history(bucket_ts) {
            let mut next = self.current().clone();
            next.record_history(bucket_ts);
            self.commit(next)?;
        }
        Ok(())
    }

    /// 确认单个日汇总，补齐旧键也不会回退高水位。
    pub fn advance_daily_rollup(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > 0 && !self.cursor.has_daily(bucket_ts) {
            let mut next = self.current().clone();
            next.record_daily(bucket_ts);
            self.commit(next)?;
        }
        Ok(())
    }

    fn commit(&mut self, next: BackfillCursor) -> Result<(), SpoolError> {
        cfsmx_storage::replace(&self.path, &serde_json::to_vec(&next)?)?;
        self.cursor = Arc::new(next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_receipts_survive_midnight_and_nonstandard_widths() -> Result<(), SpoolError> {
        let dir = tempfile::tempdir()?;
        let start = 20_000 * DAY_MS;
        let mut disk = CursorStore::open(dir.path())?;
        disk.advance_history(start + DAY_MS)?;
        disk.advance_daily_rollup(start)?;
        let snapshot = disk.snapshot();
        // 整五分钟的位图跨字边界，另有一个自定义间隔的桶。
        for offset in [63 * SLOT_MS, 64 * SLOT_MS, DAY_MS - SLOT_MS, 301_000] {
            disk.advance_history(start + offset)?;
        }
        assert!(!snapshot.has_history(start + 301_000));
        let saved = CursorStore::open(dir.path())?;
        let current = saved.current();
        assert_eq!(current, disk.current());
        assert_eq!(current.last_history_bucket_ts, start + DAY_MS);
        assert!(current.has_daily(start));
        assert!(!current.has_daily(start + DAY_MS));
        assert!(current.has_history(start + 301_000));
        assert!(!current.has_history(start + 302_000));
        for slot in 0..=288 {
            assert_eq!(
                current.has_history(start + slot * SLOT_MS),
                matches!(slot, 63 | 64 | 287 | 288),
                "位置 {slot}"
            );
        }
        Ok(())
    }
}
