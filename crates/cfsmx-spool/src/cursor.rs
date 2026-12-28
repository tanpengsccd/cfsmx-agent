//! Atomic cursor persistence tracking successfully backfilled timestamps.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::store::SpoolError;

/// Highest successfully backfilled bucket timestamps (Unix milliseconds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfillCursor {
    /// Highest `bucket_ts` (ms) acknowledged for `tier = "history"`.
    pub last_history_bucket_ts: i64,
    /// Highest `bucket_ts` (ms) acknowledged for `tier = "daily_rollup"`.
    pub last_daily_rollup_ts: i64,
}

/// Atomic disk store for `cursor.json`.
#[derive(Debug)]
pub struct CursorStore {
    path: PathBuf,
    cursor: BackfillCursor,
}

impl CursorStore {
    /// Loads `cursor.json` from `dir` or initializes a zero cursor if absent/corrupt.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SpoolError> {
        let path = dir.as_ref().join("cursor.json");
        let cursor = match cfsmx_storage::read(&path)? {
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
        Ok(Self { path, cursor })
    }

    /// 只接受同一个物理命名空间下的分片与游标。
    #[must_use]
    pub fn belongs_to(&self, dir: &Path) -> bool {
        self.path.parent() == Some(dir)
    }

    /// Returns the current cursor snapshot.
    #[must_use]
    pub const fn current(&self) -> &BackfillCursor {
        &self.cursor
    }

    /// Advances the history cursor monotonically and persists atomically.
    pub fn advance_history(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > self.cursor.last_history_bucket_ts {
            let mut next = self.cursor.clone();
            next.last_history_bucket_ts = bucket_ts;
            self.commit(next)?;
        }
        Ok(())
    }

    /// Advances the daily rollup cursor monotonically and persists atomically.
    pub fn advance_daily_rollup(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > self.cursor.last_daily_rollup_ts {
            let mut next = self.cursor.clone();
            next.last_daily_rollup_ts = bucket_ts;
            self.commit(next)?;
        }
        Ok(())
    }

    fn commit(&mut self, next: BackfillCursor) -> Result<(), SpoolError> {
        cfsmx_storage::replace(&self.path, &serde_json::to_vec_pretty(&next)?)?;
        self.cursor = next;
        Ok(())
    }
}
