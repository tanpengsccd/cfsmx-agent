//! Crash-safe UTC daily-shard gzipped JSONL spool with three hard disk guardrails.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cfsmx_protocol::MetricSample;
use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sysinfo::Disks;
use thiserror::Error;
use tracing::{debug, warn};

/// Default maximum shard retention age in days (365 days).
pub const DEFAULT_MAX_AGE_DAYS: u32 = 365;
/// Default maximum total spool footprint on disk (500 MiB).
pub const DEFAULT_MAX_BYTES: u64 = 500 * 1024 * 1024;
/// Default minimum free space percentage on the spool filesystem (5.0%).
pub const DEFAULT_MIN_FREE_DISK_PERCENT: f64 = 5.0;

/// Spool storage errors.
#[derive(Debug, Error)]
pub enum SpoolError {
    /// Filesystem I/O failure.
    #[error("spool I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization failure.
    #[error("spool JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration parameters controlling the three spool guardrails.
#[derive(Debug, Clone, PartialEq)]
pub struct SpoolConfig {
    /// Root directory storing `YYYY-MM-DD.jsonl.gz` shards, `cursor.json`, and `corrupt/`.
    pub dir: PathBuf,
    /// Maximum age of shards in days before FIFO eviction.
    pub max_age_days: u32,
    /// Maximum total bytes occupied by all shards before FIFO eviction.
    pub max_bytes: u64,
    /// Minimum free disk percentage required on the spool partition.
    pub min_free_disk_percent: f64,
    /// Flush pending buffer automatically once this many samples accumulate.
    pub flush_batch_size: usize,
}

impl SpoolConfig {
    /// Builds a [`SpoolConfig`] with the production guardrail defaults (365d / 500 MiB / 5%).
    #[must_use]
    pub fn with_defaults(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            max_bytes: DEFAULT_MAX_BYTES,
            min_free_disk_percent: DEFAULT_MIN_FREE_DISK_PERCENT,
            flush_batch_size: 16,
        }
    }
}

/// Available vs total bytes on the filesystem containing the spool directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpaceInfo {
    /// Total partition capacity in bytes.
    pub total_bytes: u64,
    /// Currently available space in bytes.
    pub available_bytes: u64,
}

impl DiskSpaceInfo {
    /// Computes free space percentage (`0.0..=100.0`). Returns `100.0` if total is 0.
    #[must_use]
    pub fn free_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            return 100.0;
        }
        (self.available_bytes as f64 / self.total_bytes as f64) * 100.0
    }
}

/// Injectable filesystem free-space probe (enables deterministic unit testing of the 5% guardrail).
pub trait DiskSpaceProvider: Send + Sync + std::fmt::Debug {
    /// Returns disk space stats for the partition hosting `path`, or `None` if unavailable.
    fn disk_space(&self, path: &Path) -> Option<DiskSpaceInfo>;
}

/// Production [`DiskSpaceProvider`] backed by `sysinfo::Disks`.
#[derive(Debug, Default)]
pub struct SysinfoDiskSpaceProvider;

impl DiskSpaceProvider for SysinfoDiskSpaceProvider {
    fn disk_space(&self, path: &Path) -> Option<DiskSpaceInfo> {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let disks = Disks::new_with_refreshed_list();
        let mut best: Option<(usize, DiskSpaceInfo)> = None;
        for disk in &disks {
            let mount = disk.mount_point();
            if canonical.starts_with(mount) {
                let len = mount.as_os_str().len();
                let info = DiskSpaceInfo {
                    total_bytes: disk.total_space(),
                    available_bytes: disk.available_space(),
                };
                if best.is_none_or(|(best_len, _)| len >= best_len) {
                    best = Some((len, info));
                }
            }
        }
        best.map(|(_, info)| info)
    }
}

/// Outcome of attempting to append or flush samples into the spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Buffered in memory pending next flush.
    Buffered,
    /// Flushed durably to daily `.jsonl.gz` shard(s).
    Flushed(usize),
    /// 本批有样本超出保留范围或被立即淘汰，单独报告实际留存和丢弃数量。
    Evicted {
        /// 本批写入后仍可读取的样本数。
        retained: usize,
        /// 已被容量、日期或低磁盘保护淘汰的样本数。
        dropped: usize,
    },
    /// Paused because host disk remained below `min_free_disk_percent` even after FIFO eviction.
    PausedLowDisk,
}

/// Summary produced by guardrail patrol (`enforce_limits`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatrolReport {
    /// Shards removed due to `max_age_days`.
    pub evicted_age: usize,
    /// Shards removed due to `max_bytes`.
    pub evicted_bytes: usize,
    /// Shards removed due to `min_free_disk_percent`.
    pub evicted_low_disk: usize,
    /// Total bytes reclaimed during this patrol.
    pub reclaimed_bytes: u64,
    /// Remaining total bytes across all active shards.
    pub remaining_bytes: u64,
    /// True if disk space is STILL below `min_free_disk_percent` and writes must pause.
    pub low_disk_paused: bool,
}

/// Metadata for a single UTC daily shard file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardInfo {
    /// UTC date parsed from `YYYY-MM-DD.jsonl.gz`.
    pub date: NaiveDate,
    /// Absolute path to shard file.
    pub path: PathBuf,
    /// File size in bytes.
    pub size_bytes: u64,
    /// 快照修改时间，识别同路径等长轮换。
    pub modified: std::time::SystemTime,
}

/// 仅匹配探针生成的标准 UTC 分片，防止误操作同目录其他文件。
#[must_use]
pub fn is_shard_name(name: &str) -> bool {
    name.strip_suffix(".jsonl.gz")
        .is_some_and(|s| s.len() == 10 && NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok())
}

/// 只识别本程序定义的节点和未绑定目录。
#[must_use]
pub fn is_partition(name: &str) -> bool {
    name.strip_prefix("node-")
        .or_else(|| name.strip_prefix("pending-"))
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn shard_bytes(dir: &Path) -> Result<u64, SpoolError> {
    let mut bytes = 0_u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_shard_name) && entry.file_type()?.is_file() {
            bytes = bytes.saturating_add(entry.metadata()?.len());
        }
    }
    Ok(bytes)
}

// 多实例共用根目录。锁竞争时保留重试批次，不阻塞实时链路。
#[cfg(unix)]
fn lock_root(root: &Path) -> std::io::Result<fs::File> {
    let dir = fs::File::open(root)?;
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(dir)
}

#[cfg(windows)]
fn lock_root(root: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = root.join(".cfsmx-quota.lock");
    if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(path)
}

/// Offline spool store managing buffered writes, FIFO eviction, corruption quarantine, and reads.
#[derive(Debug)]
pub struct SpoolStore<P: DiskSpaceProvider = SysinfoDiskSpaceProvider> {
    config: SpoolConfig,
    quota_root: Option<PathBuf>,
    disk_provider: P,
    pending: Vec<MetricSample>,
    // 只保护追加、快照和隔离，不在解压或网络请求期间持锁。
    writes: Arc<Mutex<()>>,
}

impl SpoolStore<SysinfoDiskSpaceProvider> {
    /// Opens a spool store using the real system disk-space provider.
    pub fn open(config: SpoolConfig) -> Result<Self, SpoolError> {
        Self::with_disk_provider(config, SysinfoDiskSpaceProvider)
    }

    /// 分区共享根目录的容量保护。禁止链接、路径穿越和跨分区淘汰。
    pub fn open_partition(mut config: SpoolConfig, name: &str) -> Result<Self, SpoolError> {
        if !is_partition(name) {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput).into());
        }
        let root = config.dir.clone();
        cfsmx_storage::create_dir(&root)?;
        if !fs::symlink_metadata(&root)?.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput).into());
        }
        config.dir.push(name);
        let mut store = Self::open(config)?;
        store.quota_root = Some(root);
        Ok(store)
    }
}

impl<P: DiskSpaceProvider> SpoolStore<P> {
    /// Opens a spool store with a custom [`DiskSpaceProvider`] (for tests or custom environments).
    pub fn with_disk_provider(config: SpoolConfig, disk_provider: P) -> Result<Self, SpoolError> {
        cfsmx_storage::create_dir(&config.dir)?;
        if !fs::symlink_metadata(&config.dir)?.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid spool directory",
            )
            .into());
        }
        Ok(Self {
            config,
            quota_root: None,
            disk_provider,
            pending: Vec::new(),
            writes: Arc::default(),
        })
    }

    /// 同一实例后台读取使用独立缓冲，快照与写入互斥。
    #[must_use]
    pub fn reader(&self) -> SpoolStore {
        SpoolStore {
            config: self.config.clone(),
            quota_root: self.quota_root.clone(),
            disk_provider: SysinfoDiskSpaceProvider,
            pending: Vec::new(),
            writes: Arc::clone(&self.writes),
        }
    }

    /// 仅守护进程启动时修复已有分片权限，避免只读诊断修改文件。
    pub fn protect_shards(&self) -> Result<(), SpoolError> {
        let mut failure = None;
        let mut paths: Vec<_> = self.list_shards()?.into_iter().map(|s| s.path).collect();
        paths.push(self.config.dir.join("cursor.json"));
        // 旧版隔离目录只处理标准分片名加 Unix 秒时间戳，不递归，不跟随链接。
        let corrupt = self.config.dir.join("corrupt");
        if fs::symlink_metadata(&corrupt).is_ok_and(|m| m.is_dir()) {
            for entry in fs::read_dir(corrupt)? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some((shard, ts)) = name.to_str().and_then(|s| s.rsplit_once('.')) {
                    if is_shard_name(shard)
                        && ts.len() == 10
                        && ts.bytes().all(|b| b.is_ascii_digit())
                        && entry.file_type()?.is_file()
                    {
                        paths.push(entry.path());
                    }
                }
            }
        }
        for path in paths {
            if let Err(err) = cfsmx_storage::protect(&path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    failure.get_or_insert(err);
                }
            }
        }
        failure.map_or(Ok(()), |err| Err(err.into()))
    }

    fn lock_writes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.writes
            .lock()
            .unwrap_or_else(|_| panic!("spool writer poisoned"))
    }

    /// 只读导出或旧目录未经绑定，不得作为节点分片发送。
    #[must_use]
    pub fn partition(&self) -> Option<&str> {
        self.quota_root.as_ref()?;
        self.config.dir.file_name()?.to_str()
    }

    /// Returns the spool configuration.
    #[must_use]
    pub const fn config(&self) -> &SpoolConfig {
        &self.config
    }

    /// Returns the number of buffered samples not yet flushed to disk.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Appends a sample to the in-memory buffer and flushes automatically when batch threshold is hit.
    pub fn push(
        &mut self,
        sample: MetricSample,
        now: DateTime<Utc>,
    ) -> Result<WriteOutcome, SpoolError> {
        self.pending.push(sample);
        if self.pending.len() >= self.config.flush_batch_size.max(1) {
            return self.flush_at(now);
        }
        Ok(WriteOutcome::Buffered)
    }

    /// Flushes all pending samples to their corresponding UTC daily `.jsonl.gz` shard(s) after enforcing limits.
    pub fn flush(&mut self) -> Result<WriteOutcome, SpoolError> {
        self.flush_at(Utc::now())
    }

    /// Flushes pending samples at an explicit reference timestamp `now` (deterministic for tests).
    pub fn flush_at(&mut self, now: DateTime<Utc>) -> Result<WriteOutcome, SpoolError> {
        let result = self.flush_pending(now);
        // 文件系统长时间不可写时最多留两个实时上报批次，防止重试使内存无界增长。
        let max_pending = 600;
        if result.is_err() && self.pending.len() > max_pending {
            warn!(
                dropped = self.pending.len() - max_pending,
                "离线写入持续失败，重试缓冲已满"
            );
            self.pending.truncate(max_pending);
        }
        result
    }

    /// 保留整个实时上报批次，避免自动分批落盘中途失败丢弃剩余样本。
    pub fn write_batch_at(
        &mut self,
        samples: impl IntoIterator<Item = MetricSample>,
        now: DateTime<Utc>,
    ) -> Result<WriteOutcome, SpoolError> {
        self.pending.extend(samples);
        self.flush_at(now)
    }

    fn flush_pending(&mut self, now: DateTime<Utc>) -> Result<WriteOutcome, SpoolError> {
        let _root_lock = self.quota_root.as_deref().map(lock_root).transpose()?;
        let quota = self.available_quota()?;
        let report = self.patrol(now, quota)?;
        if report.low_disk_paused {
            warn!(
                min_free_percent = self.config.min_free_disk_percent,
                dropped_pending = self.pending.len(),
                "spool writes paused: host disk free space remains below threshold after eviction"
            );
            self.pending.clear();
            return Ok(WriteOutcome::PausedLowDisk);
        }

        if self.pending.is_empty() {
            return Ok(WriteOutcome::Flushed(0));
        }

        if quota == 0 {
            return Err(std::io::Error::other("共享离线目录已满，请核对其他节点及旧分片").into());
        }
        let batch = std::mem::take(&mut self.pending);
        let attempted = batch.len();
        let cutoff = (now - Duration::days(i64::from(self.config.max_age_days))).date_naive();
        let mut written = BTreeMap::new();
        let mut by_date: BTreeMap<NaiveDate, Vec<MetricSample>> = BTreeMap::new();
        for sample in batch {
            let date = Utc
                .timestamp_millis_opt(sample.timestamp)
                .single()
                .map_or_else(|| now.date_naive(), |dt| dt.date_naive());
            if date >= cutoff {
                by_date.entry(date).or_default().push(sample);
            }
        }

        let expired = attempted - by_date.values().map(Vec::len).sum::<usize>();
        if expired > 0 {
            warn!(expired, "离线样本超过保留期，已跳过");
        }
        while let Some((date, samples)) = by_date.pop_first() {
            let result = (|| {
                let member = gzip_member(&samples)?;
                if self.quota_root.is_some() {
                    // 在追加前为整个 member 预留空间，避免追加后立即淘汰且误报成功。
                    let remaining = quota.checked_sub(member.len() as u64).ok_or_else(|| {
                        std::io::Error::other("共享离线目录剩余容量不足，请核对其他节点及旧分片")
                    })?;
                    if self.total_bytes()? > remaining
                        && self.patrol(now, remaining)?.low_disk_paused
                    {
                        return Err(std::io::Error::other("磁盘剩余空间不足").into());
                    }
                }
                let _guard = self.lock_writes();
                append_member(&self.shard_path(date), &member)
            })();
            if let Err(err) = result {
                self.pending = samples;
                self.pending.extend(by_date.into_values().flatten());
                return Err(err);
            }
            written.insert(date, samples.len());
        }
        self.patrol(now, quota)?;
        let retained = self
            .list_shards()?
            .iter()
            .filter_map(|s| written.get(&s.date))
            .sum::<usize>();
        let dropped = attempted - retained;
        if dropped > 0 {
            warn!(
                retained,
                dropped, "离线批次未全部留存，请核对保留期和磁盘容量"
            );
            return Ok(WriteOutcome::Evicted { retained, dropped });
        }
        Ok(WriteOutcome::Flushed(retained))
    }

    // 其他节点及未认领的旧分片只计入容量，绝不由当前节点清理。
    fn available_quota(&self) -> Result<u64, SpoolError> {
        let Some(root) = &self.quota_root else {
            return Ok(self.config.max_bytes);
        };
        let mut occupied = shard_bytes(root)?;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_name().to_str().is_some_and(is_partition)
                && entry.path() != self.config.dir
                && entry.file_type()?.is_dir()
            {
                occupied = occupied.saturating_add(shard_bytes(&entry.path())?);
            }
        }
        Ok(self.config.max_bytes.saturating_sub(occupied))
    }

    /// Enforces all three hard guardrails in order: age -> max bytes -> minimum free disk %.
    pub fn enforce_limits(&self, now: DateTime<Utc>) -> Result<PatrolReport, SpoolError> {
        let _root_lock = self.quota_root.as_deref().map(lock_root).transpose()?;
        self.patrol(now, self.available_quota()?)
    }

    fn patrol(&self, now: DateTime<Utc>, quota: u64) -> Result<PatrolReport, SpoolError> {
        self.patrol_shards(now, quota, self.list_shards()?)
    }

    fn patrol_shards(
        &self,
        now: DateTime<Utc>,
        quota: u64,
        mut shards: Vec<ShardInfo>,
    ) -> Result<PatrolReport, SpoolError> {
        let mut report = PatrolReport::default();

        // 1. Age limit (FIFO oldest first)
        let cutoff_date = (now - Duration::days(i64::from(self.config.max_age_days))).date_naive();
        let mut kept = Vec::with_capacity(shards.len());
        for shard in shards {
            if shard.date < cutoff_date {
                fs::remove_file(&shard.path)?;
                report.evicted_age += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(shard.size_bytes);
            } else {
                kept.push(shard);
            }
        }
        shards = kept;

        // 2. Total byte cap (FIFO oldest first)
        let mut total_bytes: u64 = shards.iter().map(|s| s.size_bytes).sum();
        let mut idx = 0usize;
        while total_bytes > quota && idx < shards.len() {
            let victim = &shards[idx];
            fs::remove_file(&victim.path)?;
            total_bytes = total_bytes.saturating_sub(victim.size_bytes);
            report.evicted_bytes += 1;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(victim.size_bytes);
            idx += 1;
        }
        if total_bytes > quota {
            return Err(std::io::Error::other("离线分片超限且无法淘汰").into());
        }
        if report.evicted_bytes > 0 {
            warn!(
                count = report.evicted_bytes,
                "达到共享容量上限，已淘汰本节点最旧分片"
            );
        }
        shards.drain(0..idx);

        // 3. Host disk free space guardrail (FIFO oldest first, then pause writes if still below threshold)
        if let Some(space) = self.disk_provider.disk_space(&self.config.dir) {
            if space.free_percent() < self.config.min_free_disk_percent {
                let mut evict_idx = 0usize;
                while evict_idx < shards.len() {
                    let current_space = self
                        .disk_provider
                        .disk_space(&self.config.dir)
                        .unwrap_or(space);
                    if current_space.free_percent() >= self.config.min_free_disk_percent {
                        break;
                    }
                    let victim = &shards[evict_idx];
                    fs::remove_file(&victim.path)?;
                    total_bytes = total_bytes.saturating_sub(victim.size_bytes);
                    report.evicted_low_disk += 1;
                    report.reclaimed_bytes =
                        report.reclaimed_bytes.saturating_add(victim.size_bytes);
                    evict_idx += 1;
                }
                let final_space = self
                    .disk_provider
                    .disk_space(&self.config.dir)
                    .unwrap_or(space);
                if final_space.free_percent() < self.config.min_free_disk_percent {
                    report.low_disk_paused = true;
                }
            }
        }

        report.remaining_bytes = total_bytes;
        Ok(report)
    }

    /// Lists all active `YYYY-MM-DD.jsonl.gz` shards sorted oldest-first.
    pub fn list_shards(&self) -> Result<Vec<ShardInfo>, SpoolError> {
        let mut shards = Vec::new();
        let _guard = self.lock_writes();
        for entry in fs::read_dir(&self.config.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_shard_name(name) || !entry.file_type()?.is_file() {
                continue;
            }
            let date_str = name.trim_end_matches(".jsonl.gz");
            let Ok(date) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") else {
                continue;
            };
            let meta = entry.metadata()?;
            let size_bytes = meta.len();
            shards.push(ShardInfo {
                date,
                path,
                size_bytes,
                modified: meta.modified()?,
            });
        }
        shards.sort_by_key(|s| s.date);
        Ok(shards)
    }

    /// Reads all valid [`MetricSample`] lines from a shard, skipping corrupted JSON lines.
    /// 读取到截断尾部时，保留原件并原子重建健康前缀，确保后续批次可重启续传。
    pub fn read_shard_resilient(&self, shard: &ShardInfo) -> Result<Vec<MetricSample>, SpoolError> {
        self.read_shard(shard, true)
    }

    // 导出只返回可读前缀，尤其不能替未绑定旧目录擅自迁移或隔离数据。
    pub(crate) fn read_shard(
        &self,
        shard: &ShardInfo,
        repair: bool,
    ) -> Result<Vec<MetricSample>, SpoolError> {
        let file = cfsmx_storage::reader(&shard.path)?;
        let decoder = MultiGzDecoder::new(file.take(shard.size_bytes));
        let mut reader = BufReader::new(decoder);
        let mut line = String::new();
        let mut samples = Vec::new();
        let mut skipped_lines = 0usize;

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<MetricSample>(trimmed) {
                        Ok(sample) => samples.push(sample),
                        Err(err) => {
                            skipped_lines += 1;
                            debug!(path = %shard.path.display(), error = %err, "skipping corrupt JSONL line in spool shard");
                        }
                    }
                }
                Err(err) => {
                    if !matches!(
                        err.kind(),
                        std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::InvalidInput
                    ) {
                        return Err(err.into());
                    }
                    warn!(
                        path = %shard.path.display(),
                        error = %err,
                        recovered_samples = samples.len(),
                        repair,
                        "离线分片损坏，仅能恢复完整记录"
                    );
                    if repair {
                        // Windows 原子替换前须关闭解码器持有的原件句柄。
                        drop(reader);
                        self.repair_shard(shard, &samples)?;
                    }
                    break;
                }
            }
        }

        if skipped_lines > 0 {
            warn!(
                path = %shard.path.display(),
                skipped_lines,
                "skipped corrupted lines while reading spool shard"
            );
        }
        Ok(samples)
    }

    fn repair_shard(&self, shard: &ShardInfo, samples: &[MetricSample]) -> Result<(), SpoolError> {
        let member = gzip_member(samples)?;
        let _root_lock = self.quota_root.as_deref().map(lock_root).transpose()?;
        let _guard = self.lock_writes();
        let meta = fs::symlink_metadata(&shard.path)?;
        if !meta.is_file()
            || meta.len() != shard.size_bytes
            || meta.modified()? != shard.modified
            || shard.path != self.shard_path(shard.date)
        {
            return Err(std::io::Error::other("分片已变化，稍后重新扫描").into());
        }
        if samples.is_empty() {
            cfsmx_storage::quarantine(&shard.path)?;
            return Ok(());
        }
        let other = shard_bytes(&self.config.dir)?.saturating_sub(shard.size_bytes);
        let bytes = member.len() as u64;
        if bytes.saturating_add(other) > self.available_quota()? {
            return Err(std::io::Error::other("修复后活动分片超限，保留原件等待重试").into());
        }
        if let Some(mut disk) = self.disk_provider.disk_space(&self.config.dir) {
            disk.available_bytes = disk
                .available_bytes
                .saturating_sub(shard.size_bytes.saturating_add(bytes));
            if disk.free_percent() < self.config.min_free_disk_percent {
                return Err(std::io::Error::other("磁盘不足以保存原件和修复分片，稍后重试").into());
            }
        }
        cfsmx_storage::repair(&shard.path, &member)?;
        Ok(())
    }

    /// Returns total disk bytes currently occupied by all active shards.
    pub fn total_bytes(&self) -> Result<u64, SpoolError> {
        Ok(self.list_shards()?.iter().map(|s| s.size_bytes).sum())
    }

    /// Queries current free disk percentage on the spool filesystem.
    #[must_use]
    pub fn free_disk_percent(&self) -> Option<f64> {
        self.disk_provider
            .disk_space(&self.config.dir)
            .map(|s| s.free_percent())
    }

    fn shard_path(&self, date: NaiveDate) -> PathBuf {
        self.config
            .dir
            .join(format!("{}.jsonl.gz", date.format("%Y-%m-%d")))
    }
}

fn gzip_member(samples: &[MetricSample]) -> Result<Vec<u8>, SpoolError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    for sample in samples {
        serde_json::to_writer(&mut encoder, sample)?;
        encoder.write_all(b"\n")?;
    }
    Ok(encoder.finish()?)
}

#[cfg(test)]
fn append_gzip_lines(path: &Path, samples: &[MetricSample]) -> Result<(), SpoolError> {
    append_member(path, &gzip_member(samples)?)
}

fn append_member(path: &Path, member: &[u8]) -> Result<(), SpoolError> {
    let file = cfsmx_storage::append(path)?;
    let original_size = file.metadata()?.len();
    let write_member = || -> Result<(), SpoolError> {
        (&file).write_all(member)?;
        file.sync_all()?;
        #[cfg(unix)]
        if original_size == 0 {
            if let Some(dir) = path.parent() {
                fs::File::open(dir)?.sync_all()?;
            }
        }
        Ok(())
    };
    if let Err(err) = write_member() {
        // 不留半个 gzip member，后续追加才可由多成员解码器读取。
        file.set_len(original_size)?;
        file.sync_all()?;
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tempfile::tempdir;

    #[derive(Debug, Clone)]
    struct FakeDisk {
        total: u64,
        available: Arc<AtomicU64>,
    }

    impl DiskSpaceProvider for FakeDisk {
        fn disk_space(&self, _path: &Path) -> Option<DiskSpaceInfo> {
            Some(DiskSpaceInfo {
                total_bytes: self.total,
                available_bytes: self.available.load(Ordering::SeqCst),
            })
        }
    }

    fn sample_at(ts_ms: i64, cpu: f64) -> MetricSample {
        MetricSample {
            timestamp: ts_ms,
            cpu,
            ram_total: 4096,
            ram_used: 1024,
            ..MetricSample::default()
        }
    }

    #[test]
    fn failed_fifo_delete_never_reclaims_bytes_or_skips_to_the_next_day() -> Result<(), SpoolError>
    {
        let root = tempdir()?;
        let available = Arc::new(AtomicU64::new(50_000_000));
        let disk = FakeDisk {
            total: 100_000_000,
            available: available.clone(),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 27, 12, 0, 0).unwrap();
        let mut store =
            SpoolStore::with_disk_provider(SpoolConfig::with_defaults(root.path()), disk)?;
        store.write_batch_at(
            [
                sample_at((now - Duration::days(1)).timestamp_millis(), 11.0),
                sample_at(now.timestamp_millis(), 22.0),
            ],
            now,
        )?;
        let before = store.total_bytes()?;
        let mut snapshot = store.list_shards()?;
        let oldest = snapshot[0].size_bytes;
        // 注入系统级删除错误。即使使用特权账号也无法用 remove_file 删除目录。
        snapshot[0].path = root.path().to_owned();
        for (at, cap, free) in [
            (now + Duration::days(365), before, 50_000_000),
            (now, before - 1, 50_000_000),
            (now, before, 1_000_000),
        ] {
            available.store(free, Ordering::SeqCst);
            assert!(store.patrol_shards(at, cap, snapshot.clone()).is_err());
            assert_eq!(store.total_bytes()?, before);
            assert_eq!(store.list_shards()?.len(), 2);
        }
        available.store(50_000_000, Ordering::SeqCst);
        let report = store.patrol(now, before - 1)?;
        assert_eq!(report.evicted_bytes, 1);
        assert_eq!(report.reclaimed_bytes, oldest);
        assert_eq!(report.remaining_bytes, store.total_bytes()?);
        assert_eq!(report.remaining_bytes, before - oldest);
        Ok(())
    }

    #[test]
    fn enforces_age_and_byte_limits_fifo() {
        let dir = tempdir().expect("tempdir");
        let disk = FakeDisk {
            total: 100_000_000,
            available: Arc::new(AtomicU64::new(50_000_000)),
        };
        let mut cfg = SpoolConfig::with_defaults(dir.path());
        cfg.max_age_days = 10;
        cfg.max_bytes = 250; // tight cap so only newest shard(s) survive
        cfg.flush_batch_size = 1;

        let mut store = SpoolStore::with_disk_provider(cfg, disk).expect("open");
        let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 0, 0).unwrap();

        // Day 1: 15 days old -> evicted by max_age_days
        let old_ts = Utc
            .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .unwrap()
            .timestamp_millis();
        let _ = store.push(sample_at(old_ts, 10.0), now).expect("push");

        // Day 2..4 within age window -> oldest evicted by max_bytes
        for day in [17, 18, 19] {
            let ts = Utc
                .with_ymd_and_hms(2026, 6, day, 12, 0, 0)
                .unwrap()
                .timestamp_millis();
            let _ = store
                .push(sample_at(ts, f64::from(day)), now)
                .expect("push");
        }

        let shards = store.list_shards().expect("list");
        assert!(shards
            .iter()
            .all(|s| s.date >= NaiveDate::from_ymd_opt(2026, 6, 10).unwrap()));
        let total: u64 = shards.iter().map(|s| s.size_bytes).sum();
        assert!(total <= 250, "total bytes {total} exceeded cap 250");
    }

    #[test]
    fn pauses_writes_when_free_disk_below_5_percent_even_after_eviction() {
        let dir = tempdir().expect("tempdir");
        let avail = Arc::new(AtomicU64::new(3_000_000)); // 3% of 100MB -> below 5%
        let disk = FakeDisk {
            total: 100_000_000,
            available: avail,
        };
        let mut cfg = SpoolConfig::with_defaults(dir.path());
        cfg.flush_batch_size = 1;
        let mut store = SpoolStore::with_disk_provider(cfg, disk).expect("open");
        let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 0, 0).unwrap();

        // Seed an older shard file directly to verify eviction runs first
        let seed_path = dir.path().join("2026-06-19.jsonl.gz");
        append_gzip_lines(
            &seed_path,
            &[sample_at(now.timestamp_millis() - 86_400_000, 12.0)],
        )
        .expect("seed");
        assert!(seed_path.exists());

        let outcome = store
            .push(sample_at(now.timestamp_millis(), 55.0), now)
            .expect("push");
        assert_eq!(outcome, WriteOutcome::PausedLowDisk);
        assert!(
            !seed_path.exists(),
            "existing shard should have been evicted"
        );
        assert_eq!(store.list_shards().expect("list").len(), 0);
    }

    #[test]
    fn truncated_shard_is_replaced_and_can_be_reopened() -> Result<(), SpoolError> {
        let dir = tempdir()?;
        let store = SpoolStore::open(SpoolConfig::with_defaults(dir.path()))?;
        let sample = sample_at(1_750_000_000_000, 22.5);
        let path = dir.path().join("2025-06-15.jsonl.gz");
        let mut bytes = gzip_member(std::slice::from_ref(&sample))?;
        bytes.truncate(bytes.len() - 5);
        fs::write(&path, &bytes)?;

        let recovered = store.read_shard_resilient(&store.list_shards()?[0])?;
        assert_eq!(recovered, [sample]);
        let backup = fs::read_dir(dir.path().join("corrupt"))?.next().unwrap()?;
        assert_eq!(fs::read(backup.path())?, bytes);
        let mut decoded = String::new();
        MultiGzDecoder::new(fs::File::open(path)?).read_to_string(&mut decoded)?;
        assert_eq!(decoded.trim(), serde_json::to_string(&recovered[0])?);
        Ok(())
    }

    #[test]
    fn quarantines_corrupt_gzip_shard_and_skips_bad_json_lines() {
        let dir = tempdir().expect("tempdir");
        let store = SpoolStore::open(SpoolConfig::with_defaults(dir.path())).expect("open");

        // 1. Corrupt gzip file
        let bad_gz = dir.path().join("2026-06-18.jsonl.gz");
        fs::write(&bad_gz, b"not valid gzip bytes").expect("write corrupt");

        // 2. Valid gzip file with one valid JSON line + one corrupt JSON line
        let mixed_gz = dir.path().join("2026-06-19.jsonl.gz");
        {
            let file = fs::File::create(&mixed_gz).expect("create");
            let mut enc = GzEncoder::new(file, Compression::fast());
            let valid = serde_json::to_string(&sample_at(1_750_000_000_000, 22.5)).expect("json");
            writeln!(enc, "{valid}").expect("write valid");
            writeln!(enc, "{{broken_json").expect("write bad");
            enc.finish().expect("finish");
        }

        let shards = store.list_shards().expect("list");
        assert_eq!(shards.len(), 2);

        let r0 = store.read_shard_resilient(&shards[0]).expect("read bad");
        assert_eq!(r0.len(), 0);
        assert!(!bad_gz.exists(), "corrupt shard should be moved out");
        assert!(dir.path().join("corrupt").exists());

        let r1 = store.read_shard_resilient(&shards[1]).expect("read mixed");
        assert_eq!(r1.len(), 1);
        assert!((r1[0].cpu - 22.5).abs() < f64::EPSILON);
    }

    #[test]
    fn reads_all_samples_across_multiple_single_sample_gzip_member_flushes() {
        let dir = tempdir().expect("tempdir");
        let cfg = SpoolConfig::with_defaults(dir.path());
        assert_eq!(cfg.flush_batch_size, 16);
        let mut store = SpoolStore::open(cfg).expect("open");
        let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 0, 0).unwrap();

        for idx in 0..3 {
            let ts = Utc
                .with_ymd_and_hms(2026, 6, 20, 12, idx, 0)
                .unwrap()
                .timestamp_millis();
            let push_out = store
                .push(sample_at(ts, 10.0 + f64::from(idx)), now)
                .expect("push");
            assert_eq!(push_out, WriteOutcome::Buffered);
            let flush_out = store.flush_at(now).expect("explicit flush");
            assert_eq!(flush_out, WriteOutcome::Flushed(1));
        }

        let shards = store.list_shards().expect("list shards");
        assert_eq!(shards.len(), 1);
        let samples = store
            .read_shard_resilient(&shards[0])
            .expect("read multi-member gzip shard");
        assert_eq!(
            samples.len(),
            3,
            "MultiGzDecoder must read all 3 appended gzip members"
        );
        assert!((samples[0].cpu - 10.0).abs() < f64::EPSILON);
        assert!((samples[1].cpu - 11.0).abs() < f64::EPSILON);
        assert!((samples[2].cpu - 12.0).abs() < f64::EPSILON);
    }
}
