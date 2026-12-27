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
    apply_cli_overrides(&mut cfg, &args.common)?;

    if cfg.secret.trim().is_empty() || cfg.worker_url.trim().is_empty() {
        bail!(
            "missing -secret or -url (no valid config found at {})",
            paths.config_file.display()
        );
    }

    let mut collector = SysinfoCollector::new();
    let mut ledger = TrafficLedger::open(&paths.traffic_file)?;
    let mut spool = SpoolStore::open(SpoolConfig::with_defaults(&paths.spool_dir))?;
    let mut cursor = CursorStore::open(&paths.spool_dir)?;
    let mut prober = TargetProber::new();
    let mut ip_cache = PublicIpCache::new(&cfg.ua);
    let http_reporter = HttpReporter::new();
    let mut backfill = BackfillScheduler::new();

    let mut wss_session: Option<WssSession> = None;
    let mut wss_retry_after: Option<Instant> = None;
    let mut wss_dynamic_interval: Option<Duration> = None;
    let mut panel_healthy = false;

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
                            panel_healthy = true;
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

                if !sample_due && !report_due {
                    // Live heartbeat idle: flush any stranded pending samples, then run at most 1 low-priority backfill batch
                    if panel_healthy {
                        flush_pending_spool(&mut spool, now_utc);
                        let _ = backfill.tick(&cfg, &spool, &mut cursor, now_utc).await;
                    }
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
                                panel_healthy = true;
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
                                panel_healthy = true;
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
                                panel_healthy = true;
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
                            let was_unhealthy = !panel_healthy;
                            delivered = true;
                            panel_healthy = true;
                            if was_unhealthy {
                                flush_pending_spool(&mut spool, now_utc);
                            }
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
                            panel_healthy = false;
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
                            panel_healthy = false;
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

                if delivered {
                    let _ = ledger.flush();
                }
                last_report_at = Some(now_inst);
                last_sample_at = Some(now_inst);
            }
        }
    }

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
    let mut last_outcome = WriteOutcome::Flushed(0);
    for sample in samples {
        last_outcome = spool.push(sample, now)?;
        if last_outcome == WriteOutcome::PausedLowDisk {
            return Ok(WriteOutcome::PausedLowDisk);
        }
    }
    if spool.pending_len() > 0 {
        return spool.flush_at(now);
    }
    Ok(last_outcome)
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
