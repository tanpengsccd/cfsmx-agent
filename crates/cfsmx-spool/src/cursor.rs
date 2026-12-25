//! Atomic cursor persistence tracking successfully backfilled timestamps.

use std::fs::{self, File};
use std::io::Write;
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
        let cursor = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            BackfillCursor::default()
        };
        Ok(Self { path, cursor })
    }

    /// Returns the current cursor snapshot.
    #[must_use]
    pub const fn current(&self) -> &BackfillCursor {
        &self.cursor
    }

    /// Advances the history cursor monotonically and persists atomically.
    pub fn advance_history(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > self.cursor.last_history_bucket_ts {
            self.cursor.last_history_bucket_ts = bucket_ts;
            self.save()?;
        }
        Ok(())
    }

    /// Advances the daily rollup cursor monotonically and persists atomically.
    pub fn advance_daily_rollup(&mut self, bucket_ts: i64) -> Result<(), SpoolError> {
        if bucket_ts > self.cursor.last_daily_rollup_ts {
            self.cursor.last_daily_rollup_ts = bucket_ts;
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), SpoolError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.cursor)?;
        {
            let mut file = File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}
