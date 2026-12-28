//! Core probe daemon loop combining WSS + HTTP fallback, offline spool buffering,
//! rate-limited backfill, monthly traffic ledger, and graceful shutdown flush.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use cfsmx_collect::{
    probe_nvidia_gpu, GpuProbeStatus, MetricsCollector, ProbeConfig, ProbeSnapshot, PublicIpCache,
    SysinfoCollector, TargetProber, TrafficLedger,
};
use cfsmx_protocol::{
    is_valid_user_agent, parse_remote_config_form, AgentConfig, ClockSnapshot, ConnectionMode,
    MetricSample, RemoteConfigResponse, TimedMetricSample, UpdatePayload, WssServerFrame,
    AGENT_CONFIG_SCHEMA_VERSION,
};
use cfsmx_spool::{
    CursorStore, DiskSpaceProvider, SpoolConfig, SpoolError, SpoolStore, WriteOutcome,
};
use chrono::{DateTime, Local, Utc};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::backfill::BackfillScheduler;
use crate::cli::RunArgs;
use crate::config_store::{apply_dynamic_patch, read_config, write_config};
use crate::paths::InstancePaths;
use crate::service::apply_cli_overrides;
use crate::transport::{HttpReportOutcome, HttpReporter, WssConnectOutcome, WssSession};

const PROBE_INTERVAL: Duration = Duration::from_secs(20);
const GPU_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const MAX_BATCH_SAMPLES: usize = 300;

/// Runs the foreground agent loop until `shutdown_rx` signals `true` (or SIGTERM/SIGINT).
pub async fn run_daemon(args: &RunArgs, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
    let mut paths = InstancePaths::resolve(&args.common.instance)?;
    if let Some(cfg_override) = &args.common.config {
        paths = paths.with_config_override(cfg_override);
    }

    let mut cfg = if paths.config_file.exists() {
        read_config(&paths.config_file)?
    } else {
        AgentConfig::default()
    };
    if !cfg.secret.trim().is_empty() || !cfg.worker_url.trim().is_empty() {
        cfsmx_storage::protect(&paths.config_file)?;
    }
    apply_cli_overrides(&mut cfg, &args.common)?;
    if let Some(dir) = &args.common.spool_dir {
        paths.set_cli_spool_dir(dir)?;
    } else if let Some(dir) = &cfg.spool_dir {
        paths.set_spool_dir(dir)?;
    }

    if cfg.secret.trim().is_empty() || cfg.worker_url.trim().is_empty() {
        bail!(
            "missing -secret or -url (no valid config found at {})",
            paths.config_file.display()
        );
    }

    let mut collector = SysinfoCollector::new();
    let mut ledger = TrafficLedger::open_for_collection(&paths.traffic_file);
    let mut spool = SpoolStore::open(SpoolConfig::with_defaults(&paths.spool_dir))?;
    if let Err(err) = spool.protect_shards() {
        warn!(error = %err, "旧分片权限修复失败，请检查文件归属和链接");
    }
    let mut prober = TargetProber::new();
    let mut ip_cache = PublicIpCache::new(&cfg.ua);
    let http_reporter = HttpReporter::new();
    let (backfill_tx, backfill_rx) = watch::channel(None);
    let worker = tokio::spawn(backfill_worker(spool.reader(), backfill_rx));
    let mut ledger_retry = None;
    let mut ledger_warn = None;

    let mut wss_session: Option<WssSession> = None;
    let mut wss_retry_after: Option<Instant> = None;
    let mut wss_dynamic_interval: Option<Duration> = None;

    let mut last_probe_at: Option<Instant> = None;
    let mut last_gpu_at: Option<Instant> = None;
    let mut last_probes = ProbeSnapshot::default();
    let mut last_gpu_info = String::new();
    let mut last_report_at: Option<Instant> = None;
    let mut last_sample_at: Option<Instant> = None;
    let mut batch_samples: Vec<TimedMetricSample> = Vec::new();
    let mut clock_offset_ms: Option<i64> = None;

    info!(
        service = %paths.service_name,
        worker_url = %cfg.worker_url,
        mode = %cfg.connection_mode,
        spool_dir = %paths.spool_dir.display(),
        "cfsmx-agent started"
    );

    let mut tick_interval = tokio::time::interval(Duration::from_secs(1));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("shutdown signal received; flushing traffic ledger and offline spool");
                    break;
                }
            }
            _ = tick_interval.tick() => {
                let now_inst = Instant::now();
                let now_utc = Utc::now();

                // 1. Periodic latency & public IP probes
                if last_probe_at.is_none_or(|t| t.elapsed() >= PROBE_INTERVAL) {
                    let (ipv4, ipv6) = ip_cache.get_or_refresh().await;
                    let pcfg = probe_config_from(&cfg);
                    last_probes = prober.probe_all(&pcfg, ipv4, ipv6).await;
                    last_probe_at = Some(now_inst);
                }

                // 2. Periodic GPU probe (2s timeout, graceful skip)
                if last_gpu_at.is_none_or(|t| t.elapsed() >= GPU_REFRESH_INTERVAL) {
                    last_gpu_info = match probe_nvidia_gpu().await {
                        GpuProbeStatus::Available { summary_json, .. } => summary_json,
                        GpuProbeStatus::Unavailable(_) => String::new(),
                    };
                    last_gpu_at = Some(now_inst);
                }

                // 3. Determine collection & report cadence
                let prefer_wss = cfg.connection_mode == ConnectionMode::Auto
                    && !cfg.server_id.is_empty();
                if prefer_wss
                    && wss_session.is_none()
                    && wss_retry_after.is_none_or(|t| now_inst >= t)
                {
                    match WssSession::connect(&cfg).await {
                        WssConnectOutcome::Connected { stream, clock_skew_secs } => {
                            if let Some(skew) = clock_skew_secs {
                                clock_offset_ms = Some(skew * 1000);
                            }
                            wss_session = Some(*stream);
                            info!("WSS real-time reporting channel connected");
                        }
                        WssConnectOutcome::ScheduleInactive { reason, retry_after_secs } => {
                            let delay = retry_after_secs.unwrap_or(90).clamp(30, 300);
                            wss_retry_after = Some(now_inst + Duration::from_secs(delay));
                            debug!(reason = %reason, retry_secs = delay, "WSS schedule inactive; falling back to HTTP POST");
                        }
                        WssConnectOutcome::AuthRejected { status } => {
                            wss_retry_after = Some(now_inst + Duration::from_secs(120));
                            warn!(status, "WSS handshake auth rejected; delaying retry 120s");
                        }
                        WssConnectOutcome::Failed(reason) => {
                            wss_retry_after = Some(now_inst + Duration::from_secs(60));
                            debug!(reason = %reason, "WSS connect failed; falling back to HTTP POST");
                        }
                    }
                }

                let collect_sec = cfg.collect_interval;
                let report_interval = if wss_session.is_some() {
                    wss_dynamic_interval.unwrap_or_else(|| {
                        Duration::from_secs(u64::from(cfg.wss_report_interval.unwrap_or(2)))
                    })
                } else {
                    Duration::from_secs(u64::from(cfg.report_interval.max(1)))
                };

                let sample_due = collect_sec > 0
                    && last_sample_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(u64::from(collect_sec)));
                let report_due = last_report_at.is_none_or(|t| t.elapsed() >= report_interval);

                if ledger_retry.is_some_and(|due| now_inst >= due) {
                    flush_ledger(&mut ledger, &mut ledger_retry, &mut ledger_warn);
                }
                if !sample_due && !report_due {
                    continue;
                }

                // 4. Collect host metrics and update monthly traffic ledger (in local timezone to match cf-probe)
                let host = collector.collect_host(&cfg.interface);
                let (monthly_rx, monthly_tx) = ledger.update_at(
                    &host.net_bytes,
                    cfg.reset_day,
                    &cfg.interface,
                    &Local::now(),
                );
                let pcfg = probe_config_from(&cfg);
                let sample = host.into_metric_sample(
                    monthly_rx,
                    monthly_tx,
                    last_gpu_info.clone(),
                    &pcfg,
                    &last_probes,
                );

                if sample_due && !report_due {
                    batch_samples.push(TimedMetricSample {
                        ts: sample.timestamp,
                        metrics: sample,
                    });
                    if batch_samples.len() > MAX_BATCH_SAMPLES {
                        let excess = batch_samples.len() - MAX_BATCH_SAMPLES;
                        batch_samples.drain(0..excess);
                    }
                    last_sample_at = Some(now_inst);
                    continue;
                }

                // 5. Build UpdatePayload and deliver (WSS primary -> HTTP fallback -> Spool on failure)
                let local_ms = now_utc.timestamp_millis();
                let payload = UpdatePayload {
                    id: cfg.server_id.clone(),
                    secret: cfg.secret.clone(),
                    name: if cfg.server_id.is_empty() && !cfg.name.is_empty() {
                        Some(cfg.name.clone())
                    } else {
                        None
                    },
                    time: Some(ClockSnapshot {
                        local_ms,
                        corrected_ms: local_ms + clock_offset_ms.unwrap_or(0),
                        offset_ms: clock_offset_ms,
                    }),
                    metrics: sample.clone(),
                    collect_interval: cfg.collect_interval,
                    report_interval: cfg.report_interval,
                    config_schema: Some(AGENT_CONFIG_SCHEMA_VERSION.to_string()),
                    config_md5: Some(cfg.config_md5.clone()),
                    samples: std::mem::take(&mut batch_samples),
                };

                let mut delivered = false;
                if let Some(ws) = wss_session.as_mut() {
                    if let Err(err) = ws.send_update(&payload).await {
                        warn!(error = %err, "WSS send failed; dropping WSS session and falling back to HTTP");
                        if let Some(dead) = wss_session.take() {
                            dead.close().await;
                        }
                        wss_retry_after = Some(now_inst + Duration::from_secs(60));
                    } else {
                        match ws.next_frame(Duration::from_secs(8)).await {
                            Ok(Some(WssServerFrame::Ack(ack))) => {
                                delivered = true;
                                if let Some(next_ms) = ack.next_wss_report_after_ms {
                                    wss_dynamic_interval = Some(
                                        Duration::from_millis(next_ms.clamp(1_000, 300_000) as u64),
                                    );
                                }
                                if let Some(ua) = ack.ua.as_deref() {
                                    maybe_update_ua(&mut cfg, &paths, ua);
                                }
                                if let Some(body) = ack.effective_config_body() {
                                    if let Ok(patch) = parse_remote_config_form(body, ack.effective_md5()) {
                                        handle_remote_patch(
                                            &mut cfg,
                                            &paths,
                                            &mut ledger,
                                            &mut collector,
                                            &http_reporter,
                                            patch,
                                        )
                                        .await;
                                    }
                                }
                            }
                            Ok(Some(WssServerFrame::Error(err_frame))) => {
                                warn!(code = err_frame.code, error = %err_frame.error, "WSS error frame received");
                                if let Some(dead) = wss_session.take() {
                                    dead.close().await;
                                }
                                wss_retry_after = Some(now_inst + Duration::from_secs(120));
                            }
                            Ok(Some(WssServerFrame::Config(cfg_frame))) => {
                                delivered = true;
                                if let Some(body) = cfg_frame.effective_config_body() {
                                    if let Ok(patch) =
                                        parse_remote_config_form(body, cfg_frame.effective_md5())
                                    {
                                        handle_remote_patch(
                                            &mut cfg,
                                            &paths,
                                            &mut ledger,
                                            &mut collector,
                                            &http_reporter,
                                            patch,
                                        )
                                        .await;
                                    }
                                }
                            }
                            Ok(Some(WssServerFrame::Hello(_) | WssServerFrame::Unknown(_))) => {
                                delivered = true;
                            }
                            Ok(None) | Err(_) => {
                                if let Some(dead) = wss_session.take() {
                                    dead.close().await;
                                }
                                wss_retry_after = Some(now_inst + Duration::from_secs(60));
                            }
                        }
                    }
                }

                if !delivered {
                    match http_reporter.post_update(&cfg, &payload, None).await {
                        HttpReportOutcome::Accepted {
                            remote,
                            clock_skew_secs,
                            ..
                        } => {
                            delivered = true;
                            if let Some(skew) = clock_skew_secs {
                                clock_offset_ms = Some(skew * 1000);
                            }
                            handle_http_remote(
                                &mut cfg,
                                &paths,
                                &mut ledger,
                                &mut collector,
                                &http_reporter,
                                remote,
                            )
                            .await;
                        }
                        HttpReportOutcome::Retryable { status, reason, .. } => {
                            warn!(status = ?status, reason = %reason, "live report failed; persisting sample to offline spool");
                            let mut offline_batch: Vec<MetricSample> = payload
                                .samples
                                .into_iter()
                                .map(|s| s.metrics)
                                .collect();
                            offline_batch.push(sample);
                            match persist_offline_samples(&mut spool, offline_batch, now_utc) {
                                Ok(WriteOutcome::Flushed(n)) if n > 0 => {
                                    info!(flushed = n, "persisted offline sample(s) to spool shard");
                                }
                                Ok(WriteOutcome::PausedLowDisk) => {
                                    warn!("offline spool write paused: host free disk below 5% guardrail");
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "failed to persist sample to offline spool");
                                }
                            }
                        }
                        HttpReportOutcome::Rejected {
                            status,
                            remote,
                            reason,
                        } => {
                            if let Some(new_id) = remote.auto_discovery_server_id {
                                if !new_id.is_empty() && cfg.server_id.is_empty() {
                                    cfg.server_id = new_id;
                                    let _ = write_config(&paths.config_file, &cfg);
                                }
                            }
                            warn!(status, reason = %reason, "server rejected report");
                        }
                    }
                }

                if ledger_retry.is_none() {
                    flush_ledger(&mut ledger, &mut ledger_retry, &mut ledger_warn);
                }
                if delivered {
                    flush_pending_spool(&mut spool, now_utc);
                }
                // 每秒上报也能触发补传。故障时暂停，恢复后即刻唤醒，最多一个在途批次。
                backfill_tx.send_if_modified(|active| {
                    let next = (delivered && spool.pending_len() == 0).then_some(&cfg);
                    if active.as_ref() == next {
                        return false;
                    }
                    *active = next.cloned();
                    true
                });
                last_report_at = Some(now_inst);
                last_sample_at = Some(now_inst);
            }
        }
    }

    worker.abort();
    let _ = worker.await;
    // Graceful shutdown: close WSS, flush traffic ledger and offline spool
    if let Some(ws) = wss_session {
        ws.close().await;
    }
    if let Err(err) = ledger.flush() {
        warn!(error = %err, "failed to flush monthly traffic ledger during shutdown");
    }
    if let Err(err) = spool.flush() {
        warn!(error = %err, "failed to flush offline spool during shutdown");
    }
    Ok(())
}

// 网络响应不阻塞下一轮实时心跳，扫描由调度器交给阻塞线程池。
async fn backfill_worker(spool: SpoolStore, mut state: watch::Receiver<Option<AgentConfig>>) {
    let mut scheduler = BackfillScheduler::new();
    let mut cursor = None;
    let mut retry_open = None;
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            res=state.changed()=> if res.is_err(){break;},
            _=timer.tick()=>{}
        }
        let Some(cfg) = state.borrow_and_update().clone() else {
            continue;
        };
        if cursor.is_none() {
            if retry_open.is_some_and(|at| Instant::now() < at) {
                continue;
            }
            match CursorStore::open(&spool.config().dir) {
                Ok(value) => cursor = Some(value),
                Err(err) => {
                    warn!(error=%err,"游标暂不可读，暂停补传并在一分钟后重试");
                    retry_open = Some(Instant::now() + Duration::from_secs(60));
                    continue;
                }
            }
        }
        if let Some(current) = &mut cursor {
            scheduler.tick(&cfg, &spool, current, Utc::now()).await;
        }
    }
}

fn flush_ledger(
    ledger: &mut TrafficLedger,
    retry: &mut Option<Instant>,
    last_warn: &mut Option<Instant>,
) {
    match ledger.flush() {
        Ok(()) => {
            if last_warn.take().is_some() {
                info!("月账本已恢复落盘");
            }
            *retry = None;
        }
        Err(err) => {
            if last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                warn!(error=%err,"月账本落盘失败，保留内存增量并重试");
                *last_warn = Some(Instant::now());
            }
            *retry = Some(Instant::now() + Duration::from_secs(10));
        }
    }
}

async fn handle_http_remote(
    cfg: &mut AgentConfig,
    paths: &InstancePaths,
    ledger: &mut TrafficLedger,
    collector: &mut SysinfoCollector,
    reporter: &HttpReporter,
    remote: RemoteConfigResponse,
) {
    if let Some(new_id) = remote.auto_discovery_server_id {
        if !new_id.is_empty() && cfg.server_id != new_id {
            info!(server_id = %new_id, status = ?remote.auto_discovery_status, "bound auto-discovered server_id");
            cfg.server_id = new_id;
            let _ = write_config(&paths.config_file, cfg);
        }
    }
    if let Some(ua) = remote.ua.as_deref() {
        maybe_update_ua(cfg, paths, ua);
    }
    if let Some(patch) = remote.patch {
        handle_remote_patch(cfg, paths, ledger, collector, reporter, patch).await;
    }
}

async fn handle_remote_patch(
    cfg: &mut AgentConfig,
    paths: &InstancePaths,
    ledger: &mut TrafficLedger,
    collector: &mut SysinfoCollector,
    reporter: &HttpReporter,
    patch: cfsmx_protocol::DynamicConfigPatch,
) {
    apply_dynamic_patch(cfg, &patch);
    if let Err(err) = write_config(&paths.config_file, cfg) {
        warn!(error = %err, "failed to persist synced remote config");
    }
    if let Some(corr) = patch.correction {
        let net = collector.read_net_bytes(&cfg.interface);
        if let Err(err) = ledger.apply_correction_gb(
            &net,
            cfg.reset_day,
            &cfg.interface,
            corr.rx_correction,
            corr.tx_correction,
            &Local::now(),
        ) {
            warn!(error = %err, "failed applying remote traffic correction");
        } else if let Err(err) = reporter
            .post_correction_ack(cfg, corr.rx_correction, corr.tx_correction)
            .await
        {
            warn!(error = %err, "failed acknowledging remote traffic correction");
        }
    }
}

fn maybe_update_ua(cfg: &mut AgentConfig, paths: &InstancePaths, raw_ua: &str) {
    let trimmed = raw_ua.trim();
    if is_valid_user_agent(trimmed) && cfg.ua != trimmed {
        trimmed.clone_into(&mut cfg.ua);
        let _ = write_config(&paths.config_file, cfg);
    }
}

fn probe_config_from(cfg: &AgentConfig) -> ProbeConfig {
    ProbeConfig {
        ping_mode: cfg.ping_mode,
        ping_source: cfg.ping_source.clone(),
        ct: cfg.custom_ct.clone(),
        cu: cfg.custom_cu.clone(),
        cm: cfg.custom_cm.clone(),
        bd: cfg.custom_bd.clone(),
        node_1: cfg.node_1.clone(),
        node_2: cfg.node_2.clone(),
        node_3: cfg.node_3.clone(),
        node_4: cfg.node_4.clone(),
    }
}

/// Pushes offline metric samples into `spool` and immediately flushes them to the daily
/// `.jsonl.gz` shard so short outages (`< flush_batch_size`) are crash-safe, exportable, and
/// visible to background backfill without requiring a daemon restart.
pub fn persist_offline_samples<P: DiskSpaceProvider>(
    spool: &mut SpoolStore<P>,
    samples: impl IntoIterator<Item = MetricSample>,
    now: DateTime<Utc>,
) -> Result<WriteOutcome, SpoolError> {
    spool.write_batch_at(samples, now)
}

fn flush_pending_spool<P: DiskSpaceProvider>(spool: &mut SpoolStore<P>, now: DateTime<Utc>) {
    if spool.pending_len() == 0 {
        return;
    }
    match spool.flush_at(now) {
        Ok(WriteOutcome::Flushed(n)) if n > 0 => {
            info!(
                flushed = n,
                "flushed pending offline spool sample(s) before backfill"
            );
        }
        Ok(WriteOutcome::PausedLowDisk) => {
            warn!("pending offline spool flush paused: host free disk below 5% guardrail");
        }
        Ok(_) => {}
        Err(err) => {
            warn!(error = %err, "failed to flush pending offline spool samples");
        }
    }
}

/// Creates a shutdown watch channel hooked to `SIGINT` and Unix `SIGTERM`.
#[must_use]
pub fn spawn_signal_shutdown() -> (watch::Sender<bool>, watch::Receiver<bool>) {
    let (tx, rx) = watch::channel(false);
    let tx_clone = Arc::new(tx.clone());
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                () = async {
                    if let Some(s) = sigterm.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx_clone.send(true);
    });
    (tx, rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfsmx_collect::NetBytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[test]
    fn ledger_unavailable_on_start_retries_without_reset_or_double_count() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("traffic.json");
        let bytes = |rx| NetBytes {
            rx,
            tx: 2 * rx,
            fingerprint: "demo".into(),
        };
        let now = Utc::now();
        let mut saved = TrafficLedger::open(&file)?;
        saved.update_at(&bytes(11), 1, "", &now);
        saved.update_at(&bytes(21), 1, "", &now);
        saved.flush()?;
        std::fs::remove_file(&file)?;
        std::fs::create_dir(&file)?;
        let mut live = TrafficLedger::open_for_collection(&file);
        let (mut retry, mut warned) = (None, None);
        live.update_at(&bytes(25), 1, "", &now);
        flush_ledger(&mut live, &mut retry, &mut warned);
        assert!(retry.is_some() && warned.is_some());
        let first_warning = warned;
        live.update_at(&bytes(28), 1, "", &now);
        flush_ledger(&mut live, &mut retry, &mut warned);
        assert_eq!(warned, first_warning);
        std::fs::remove_dir(&file)?;
        flush_ledger(&mut live, &mut retry, &mut warned);
        assert!(retry.is_none() && warned.is_none());
        assert_eq!(live.update_at(&bytes(31), 1, "", &now), (20, 40));
        live.flush()?;
        assert_eq!(TrafficLedger::open(&file)?.state(), live.state());
        Ok(())
    }

    #[tokio::test]
    async fn offline_reconnect_and_live_update_during_slow_backfill() -> Result<()> {
        crate::init_tls_provider();
        let dir = tempfile::tempdir()?;
        let mut spool = SpoolStore::open(SpoolConfig::with_defaults(dir.path()))?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let cfg = AgentConfig {
            worker_url: format!("http://{}/update", listener.local_addr()?),
            secret: "demo_token_placeholder".into(),
            server_id: "demo".into(),
            ..Default::default()
        };
        let (tx, rx) = watch::channel(None);
        let worker = tokio::spawn(backfill_worker(spool.reader(), rx));
        let now = Utc::now();
        let ts = now.timestamp_millis() / 600_000 * 600_000 - 600_000;
        let sample = MetricSample {
            timestamp: ts,
            ..Default::default()
        };
        persist_offline_samples(&mut spool, [sample.clone()], now)?;
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
        tx.send(Some(cfg.clone()))?;
        let (mut slow, _) = timeout(Duration::from_secs(5), listener.accept()).await??;
        let mut buf = [0u8; 4096];
        let n = slow.read(&mut buf).await?;
        assert!(buf[..n].starts_with(b"POST /api/agent/backfill "));
        tx.send(None)?;
        let payload = UpdatePayload {
            id: cfg.server_id.clone(),
            secret: cfg.secret.clone(),
            name: None,
            time: None,
            metrics: sample,
            collect_interval: 1,
            report_interval: 1,
            config_schema: Some("7".into()),
            config_md5: None,
            samples: vec![],
        };
        let reporter = HttpReporter::new();
        let live = async {
            let (mut stream, _) = listener.accept().await?;
            let n = stream.read(&mut buf).await?;
            assert!(buf[..n].starts_with(b"POST /update "));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
        };
        let (result, sent) = timeout(Duration::from_secs(5), async {
            tokio::join!(reporter.post_update(&cfg, &payload, None), live)
        })
        .await?;
        sent?;
        assert!(matches!(result, HttpReportOutcome::Accepted { .. }));
        assert!(!dir.path().join("cursor.json").exists());
        tx.send(Some(cfg))?;
        let ack =
            serde_json::json!({"ok":true,"accepted":1,"deduplicated":0,"highest_bucket_ts":ts})
                .to_string();
        slow.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ack}",
                ack.len()
            )
            .as_bytes(),
        )
        .await?;
        drop(tx);
        timeout(Duration::from_secs(5), worker).await??;
        assert_eq!(
            CursorStore::open(dir.path())?
                .current()
                .last_history_bucket_ts,
            ts
        );
        Ok(())
    }
}
