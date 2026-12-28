//! Offline gzipped daily-shard spool with three hard guardrails, tiered downsampling,
//! atomic backfill cursor persistence, and streaming JSONL/CSV export.

pub mod cursor;
pub mod downsample;
pub mod export;
pub mod store;

pub use cursor::{BackfillCursor, CursorStore};
pub use downsample::{build_daily_rollup_batches, build_history_batches, BackfillIndex};
pub use export::{export_samples, ExportFormat, ExportOptions, ExportSummary};
pub use store::{
    DiskSpaceInfo, DiskSpaceProvider, PatrolReport, SpoolConfig, SpoolError, SpoolStore,
    SysinfoDiskSpaceProvider, WriteOutcome, DEFAULT_MAX_AGE_DAYS, DEFAULT_MAX_BYTES,
    DEFAULT_MIN_FREE_DISK_PERCENT,
};
