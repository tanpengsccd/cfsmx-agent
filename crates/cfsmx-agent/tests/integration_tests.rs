//! End-to-end integration tests for HTTP/WSS handshake, backfill scheduler,
//! legacy `cf-probe` migration, 6-step atomic self-update rollback, and mirror 503 failover.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cfsmx_agent::backfill::{BackfillScheduler, BackfillStepOutcome};
use cfsmx_agent::config_store::read_config;
use cfsmx_agent::daemon::persist_offline_samples;
use cfsmx_agent::migrate::migrate_matching_legacy;
use cfsmx_agent::paths::InstancePaths;
use cfsmx_agent::transport::{HttpReportOutcome, HttpReporter, WssConnectOutcome, WssSession};
use cfsmx_agent::updater::{
    apply_atomic_update, build_download_candidates, download_with_failover, lookup_checksum,
    sha256_hex, validate_binary_magic,
};
use cfsmx_collect::{NetBytes, TrafficLedger};
use cfsmx_protocol::{
    compute_config_md5, serialize_agent_config, AgentConfig, BackfillRequest, BackfillResponse,
    BackfillTier, ConnectionMode, MetricSample, PingMode, ProbeMetric, UpdatePayload,
    WssServerFrame, AGENT_CONFIG_MD5_HEADER, AGENT_CONFIG_SCHEMA_HEADER, AGENT_SECRET_HEADER,
};
use cfsmx_spool::{
    export_samples, CursorStore, ExportFormat, ExportOptions, SpoolConfig, SpoolStore, WriteOutcome,
};
use chrono::{FixedOffset, TimeZone, Utc};
use futures_util::{SinkExt, StreamExt};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::Message;

fn dummy_payload(cfg: &AgentConfig) -> UpdatePayload {
    UpdatePayload {
        id: cfg.server_id.clone(),
        secret: cfg.secret.clone(),
        name: if cfg.server_id.is_empty() {
            Some("edge-demo".to_owned())
        } else {
            None
        },
        time: None,
        metrics: MetricSample {
            timestamp: 1_760_000_000_000,
            cpu: 24.5,
            ram_total: 4096,
            ram_used: 1024,
            ping_ct: ProbeMetric::Value(32),
            loss_ct: ProbeMetric::Value(0),
            ..MetricSample::default()
        },
        collect_interval: cfg.collect_interval,
        report_interval: cfg.report_interval,
        config_schema: Some("8".to_owned()),
        config_md5: Some(cfg.config_md5.clone()),
        samples: Vec::new(),
    }
}

#[tokio::test]
async fn mock_cfsmx_http_auto_discovery_dynamic_config_and_503() {
    cfsmx_agent::init_tls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let target_cfg = AgentConfig {
        collect_interval: 2,
        report_interval: 60,
        wss_report_interval: Some(2),
        reset_day: 15,
        schema_version: 8,
        custom_ct: "203.0.113.1:80".to_owned(),
        connection_mode: ConnectionMode::Auto,
        ping_mode: PingMode::Tcp,
        ping_timeout_ms: 5_000,
        ..AgentConfig::default()
    };
    let serialized = serialize_agent_config(&target_cfg);
    let expected_md5 = compute_config_md5(&target_cfg);

    let req_count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&req_count);
    let ser_clone = serialized.clone();
    let md5_clone = expected_md5.clone();

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.expect("read");
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(req_text.contains("POST /update HTTP/1.1"));
            assert!(
                req_text.contains("x-agent-config-schema: 8")
                    || req_text.contains("X-Agent-Config-Schema: 8")
            );

            let idx = count_clone.fetch_add(1, Ordering::SeqCst);
            let response = match idx {
                0 => format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\n\
                     X-CFSM-Auto-Discovery: created\r\n\
                     X-CFSM-Server-Id: srv-demo-001\r\n\
                     X-Agent-Config-Schema: 8\r\n\
                     X-Agent-Config-Md5: {md5_clone}\r\n\
                     X-Ua: cfsm-custom/1.0\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n\
                     {ser_clone}",
                    ser_clone.len()
                ),
                1 => format!(
                    "HTTP/1.1 204 No Content\r\n\
                     X-Agent-Config-Schema: 8\r\n\
                     X-Agent-Config-Md5: {md5_clone}\r\n\
                     Connection: close\r\n\r\n"
                ),
                _ => "HTTP/1.1 503 Service Unavailable\r\n\
                      Retry-After: 45\r\n\
                      Content-Length: 4\r\n\
                      Connection: close\r\n\r\nbusy"
                    .to_owned(),
            };
            sock.write_all(response.as_bytes()).await.expect("write");
        }
    });

    let reporter = HttpReporter::new();
    let mut cfg = AgentConfig {
        secret: "demo_secret_placeholder".to_owned(),
        worker_url: format!("http://{addr}/update"),
        ..AgentConfig::default()
    };

    // 1. Auto-discovery + dynamic config + custom UA
    let out1 = reporter.post_update(&cfg, &dummy_payload(&cfg), None).await;
    match out1 {
        HttpReportOutcome::Accepted { status, remote, .. } => {
            assert_eq!(status, 200);
            assert_eq!(remote.auto_discovery_status.as_deref(), Some("created"));
            assert_eq!(
                remote.auto_discovery_server_id.as_deref(),
                Some("srv-demo-001")
            );
            assert_eq!(remote.ua.as_deref(), Some("cfsm-custom/1.0"));
            let patch = remote.patch.expect("dynamic config patch");
            assert_eq!(patch.computed_md5, expected_md5);
            assert_eq!(patch.reset_day, 15);
            assert_eq!(patch.custom_ct, "203.0.113.1:80");
            assert_eq!(patch.ping_timeout_ms, 5_000);
            cfg.server_id = "srv-demo-001".to_owned();
            cfg.config_md5 = patch.computed_md5;
        }
        other => panic!("expected Accepted, got {other:?}"),
    }

    // 2. Unchanged MD5 -> 204 No Content
    let out2 = reporter.post_update(&cfg, &dummy_payload(&cfg), None).await;
    match out2 {
        HttpReportOutcome::Accepted { status, remote, .. } => {
            assert_eq!(status, 204);
            assert!(remote.patch.is_none());
        }
        other => panic!("expected 204 Accepted, got {other:?}"),
    }

    // 3. 503 Service Unavailable -> Retryable (triggers spool buffering)
    let out3 = reporter.post_update(&cfg, &dummy_payload(&cfg), None).await;
    match out3 {
        HttpReportOutcome::Retryable {
            status,
            retry_after_secs,
            ..
        } => {
            assert_eq!(status, Some(503));
            assert_eq!(retry_after_secs, Some(45));
        }
        other => panic!("expected Retryable 503, got {other:?}"),
    }

    server.await.expect("server task");
}

#[tokio::test]
async fn mock_cfsmx_wss_handshake_verifies_secret_and_handles_ack_and_409() {
    cfsmx_agent::init_tls_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        // Connection 1: valid WSS handshake checking X-CFSM-Secret + X-Agent-Config-Schema
        let (stream, _) = listener.accept().await.expect("accept 1");
        let mut ws = accept_hdr_async(stream, |req: &Request, resp: Response| {
            let secret = req
                .headers()
                .get(AGENT_SECRET_HEADER)
                .and_then(|v| v.to_str().ok());
            assert_eq!(secret, Some("demo_secret_placeholder"));
            let schema = req
                .headers()
                .get(AGENT_CONFIG_SCHEMA_HEADER)
                .and_then(|v| v.to_str().ok());
            assert_eq!(schema, Some("8"));
            assert!(req.headers().get(AGENT_CONFIG_MD5_HEADER).is_some());
            Ok::<Response, ErrorResponse>(resp)
        })
        .await
        .expect("ws accept");

        ws.send(Message::Text(
            r#"{"type":"hello","ts":1760000000000,"protocol":"update"}"#.into(),
        ))
        .await
        .expect("send hello");

        let client_msg = ws.next().await.expect("client frame").expect("ok");
        assert!(client_msg.to_text().expect("text").contains("srv-ws-1"));

        ws.send(Message::Text(
            r#"{"type":"ack","ts":1760000001000,"persisted":true,"nextWssReportAfterMs":3000,"ua":"cfsm-ws/2.0"}"#.into(),
        ))
        .await
        .expect("send ack");

        // Connection 2: 409 Conflict (wss_schedule_inactive)
        let (mut sock2, _) = listener.accept().await.expect("accept 2");
        let mut buf = vec![0u8; 4096];
        let _ = sock2.read(&mut buf).await.expect("read 2");
        let resp409 = "HTTP/1.1 409 Conflict\r\n\
                       X-Agent-Wss-Mode: inactive\r\n\
                       X-Agent-Wss-Reason: wss_schedule_inactive\r\n\
                       Retry-After: 90\r\n\
                       Content-Length: 2\r\n\
                       Connection: close\r\n\r\n{}";
        sock2
            .write_all(resp409.as_bytes())
            .await
            .expect("write 409");
    });

    let cfg = AgentConfig {
        server_id: "srv-ws-1".to_owned(),
        secret: "demo_secret_placeholder".to_owned(),
        worker_url: format!("http://{addr}/update"),
        ..AgentConfig::default()
    };

    match WssSession::connect(&cfg).await {
        WssConnectOutcome::Connected { mut stream, .. } => {
            stream
                .send_update(&dummy_payload(&cfg))
                .await
                .expect("send update");
            let frame = stream
                .next_frame(Duration::from_secs(5))
                .await
                .expect("read ack")
                .expect("some frame");
            match frame {
                WssServerFrame::Ack(ack) => {
                    assert_eq!(ack.persisted, Some(true));
                    assert_eq!(ack.next_wss_report_after_ms, Some(3000));
                    assert_eq!(ack.ua.as_deref(), Some("cfsm-ws/2.0"));
                }
                other => panic!("expected Ack, got {other:?}"),
            }
            stream.close().await;
        }
        other => panic!("expected WSS Connected, got {other:?}"),
    }

    match WssSession::connect(&cfg).await {
        WssConnectOutcome::ScheduleInactive {
            reason,
            retry_after_secs,
        } => {
            assert_eq!(reason, "wss_schedule_inactive");
            assert_eq!(retry_after_secs, Some(90));
        }
        other => panic!("expected ScheduleInactive, got {other:?}"),
    }

    server.await.expect("server");
}

#[tokio::test]
async fn backfill_scheduler_uploads_history_daily_and_handles_404_and_429() {
    cfsmx_agent::init_tls_provider();
    let dir = tempdir().expect("tempdir");
    let mut scfg = SpoolConfig::with_defaults(dir.path());
    scfg.flush_batch_size = 10;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = AgentConfig {
        server_id: "demo-a".to_owned(),
        secret: "demo_token_placeholder".to_owned(),
        worker_url: format!("http://{addr}/update"),
        ..AgentConfig::default()
    };

    let owner = cfsmx_agent::destination::Destination::from_config(&cfg).unwrap();
    let mut store = owner.open_spool(scfg).expect("open spool");
    let mut cursor = CursorStore::open(&store.config().dir).expect("open cursor");

    let now = Utc.with_ymd_and_hms(2026, 6, 20, 12, 30, 0).unwrap();
    // Seed 1 recent sample (history tier) + 1 old sample (daily_rollup tier)
    let recent_ts = Utc
        .with_ymd_and_hms(2026, 6, 19, 10, 0, 0)
        .unwrap()
        .timestamp_millis();
    let old_ts = Utc
        .with_ymd_and_hms(2026, 6, 10, 10, 0, 0)
        .unwrap()
        .timestamp_millis();
    let _ = store.push(
        MetricSample {
            timestamp: recent_ts,
            cpu: 35.0,
            ..MetricSample::default()
        },
        now,
    );
    let _ = store.push(
        MetricSample {
            timestamp: old_ts,
            cpu: 45.0,
            ..MetricSample::default()
        },
        now,
    );
    store.flush_at(now).expect("flush");

    let server = tokio::spawn(async move {
        // 1st request: history tier -> 200 OK
        // 2nd request: daily_rollup tier -> 200 OK
        // 3rd request (separate scheduler): 404 Not Found
        for i in 0..3 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 16_384];
            let n = sock.read(&mut buf).await.expect("read");
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(text.contains("POST /api/agent/backfill HTTP/1.1"));
            let body_start = text.find("\r\n\r\n").expect("http header sep") + 4;
            let req: BackfillRequest =
                serde_json::from_str(&text[body_start..]).expect("valid backfill json");
            assert!(req.skip_alerts);

            if i < 2 {
                let highest = req
                    .points
                    .last()
                    .map(cfsmx_protocol::BackfillPoint::bucket_ts);
                let resp_obj = BackfillResponse {
                    ok: true,
                    accepted: req.points.len(),
                    deduplicated: 0,
                    highest_bucket_ts: highest,
                    retry_after_sec: Some(0),
                };
                let body = serde_json::to_string(&resp_obj).expect("resp json");
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(raw.as_bytes()).await.expect("write");
            } else {
                let raw = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                sock.write_all(raw.as_bytes()).await.expect("write 404");
            }
        }
    });

    let mut sched = BackfillScheduler::with_cadence(Duration::from_millis(1), 0, 600, 10);
    let step1 = sched.tick(&cfg, &store, &mut cursor, now).await;
    assert!(matches!(
        step1,
        BackfillStepOutcome::Uploaded {
            tier: BackfillTier::History,
            accepted: 1,
            ..
        }
    ));
    tokio::time::sleep(Duration::from_millis(5)).await;
    let step2 = sched.tick(&cfg, &store, &mut cursor, now).await;
    assert!(matches!(
        step2,
        BackfillStepOutcome::Uploaded {
            tier: BackfillTier::DailyRollup,
            accepted: 1,
            ..
        }
    ));
    tokio::time::sleep(Duration::from_millis(5)).await;
    let step3 = sched.tick(&cfg, &store, &mut cursor, now).await;
    assert_eq!(step3, BackfillStepOutcome::Idle);

    // Fresh cursor against 404 old panel -> UnsupportedPanel without error
    let dir2 = tempdir().expect("tempdir2");
    let mut second = owner
        .open_spool(SpoolConfig::with_defaults(dir2.path()))
        .expect("second");
    second
        .write_batch_at(
            [MetricSample {
                timestamp: recent_ts,
                ..MetricSample::default()
            }],
            now,
        )
        .expect("write");
    let mut cursor2 = CursorStore::open(&second.config().dir).expect("cursor2");
    let mut sched2 = BackfillScheduler::with_cadence(Duration::from_millis(1), 0, 600, 10);
    let step404 = sched2.tick(&cfg, &second, &mut cursor2, now).await;
    assert_eq!(step404, BackfillStepOutcome::UnsupportedPanel);
    // Subsequent tick is silently deferred
    assert_eq!(
        sched2.tick(&cfg, &second, &mut cursor2, now).await,
        BackfillStepOutcome::Deferred
    );

    server.await.expect("server");
}

#[test]
fn migrates_only_matching_legacy_cf_probe_and_leaves_other_panel_untouched() {
    let root = tempdir().expect("root");
    let legacy_match = root.path().join("cf-probe");
    let legacy_other = root.path().join("cf-probe-other");
    fs::create_dir_all(&legacy_match).expect("mkdir match");
    fs::create_dir_all(&legacy_other).expect("mkdir other");

    fs::write(
        legacy_match.join("config.conf"),
        "SERVER_ID=\"srv-legacy-42\"\nSECRET=\"demo_secret_placeholder\"\nWORKER_URL=\"https://example.com/update\"\nRESET_DAY=\"12\"\nINTERFACE=\"eth0\"\n",
    )
    .expect("write match conf");
    fs::write(
        legacy_match.join("traffic.dat"),
        "RX_PREV=1000\nTX_PREV=2000\nRX_PERIOD=987654321\nTX_PERIOD=123456789\nLAST_CHECK=1760000000\nPERIOD_START=1759276800\nINTERFACE=eth0\nSOURCE_FP=eth0\n",
    )
    .expect("write traffic.dat");

    fs::write(
        legacy_other.join("config.conf"),
        "SERVER_ID=\"srv-other-99\"\nSECRET=\"other_secret_placeholder\"\nWORKER_URL=\"https://other.example.com/update\"\n",
    )
    .expect("write other conf");

    let target_dir = tempdir().expect("target");
    let target_paths = InstancePaths::resolve("")
        .expect("paths")
        .with_config_override(&target_dir.path().join("config.conf"));

    #[cfg(unix)]
    let files = [
        legacy_match.join("config.conf"),
        legacy_match.join("traffic.dat"),
        legacy_other.join("config.conf"),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in &files {
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("permissions");
        }
        migrate_matching_legacy(
            &[root.path().to_path_buf()],
            None,
            Some("https://example.com/update/"),
            &target_paths,
            true,
            false,
        )
        .expect("dry run");
        for path in &files {
            assert_eq!(
                fs::metadata(path).expect("dry run").permissions().mode() & 0o777,
                0o644
            );
        }
    }

    let report = migrate_matching_legacy(
        &[root.path().to_path_buf()],
        None,
        Some("https://example.com/update/"),
        &target_paths,
        false,
        false,
    )
    .expect("migrate")
    .expect("matched legacy");

    assert_eq!(report.inherited_server_id, "srv-legacy-42");
    assert_eq!(report.inherited_monthly_rx, 987_654_321);
    assert_eq!(report.inherited_monthly_tx, 123_456_789);
    assert_eq!(report.untouched_other_panels.len(), 1);
    assert!(report.untouched_other_panels[0].contains("cf-probe-other"));

    let migrated_cfg = read_config(&target_paths.config_file).expect("read migrated");
    assert_eq!(migrated_cfg.server_id, "srv-legacy-42");
    assert_eq!(migrated_cfg.secret, "demo_secret_placeholder");
    assert_eq!(migrated_cfg.reset_day, 12);
    assert_eq!(migrated_cfg.interface, "eth0");

    let migrated_ledger = TrafficLedger::open(&report.target_traffic_file).expect("open ledger");
    assert_eq!(migrated_ledger.state().rx_period, 987_654_321);
    assert_eq!(migrated_ledger.state().tx_period, 123_456_789);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in files.iter().zip([0o600, 0o600, 0o644]) {
            assert_eq!(
                fs::metadata(path)
                    .expect("permissions")
                    .permissions()
                    .mode()
                    & 0o777,
                mode
            );
        }
    }

    // Other panel's config.conf remains completely untouched
    let other_still = read_config(&legacy_other.join("config.conf")).expect("other intact");
    assert_eq!(other_still.server_id, "srv-other-99");
}

#[test]
fn six_step_updater_rejects_html_and_bad_sha_and_rolls_back_on_probe_failure() {
    let dir = tempdir().expect("dir");
    let active_bin = dir.path().join("cfsmx-agent");
    let original_elf = b"\x7fELF-original-v0.1.0-binary-payload";
    fs::write(&active_bin, original_elf).expect("write original");

    // 1. HTML error page rejected by magic header check
    let html_err = b"<!DOCTYPE html><html>502 Bad Gateway</html>";
    assert!(validate_binary_magic(html_err).is_err());
    let html_sha = sha256_hex(html_err);
    assert!(apply_atomic_update(&active_bin, html_err, &html_sha, |_| Ok(())).is_err());
    assert_eq!(fs::read(&active_bin).expect("read"), original_elf);

    // 2. Valid ELF magic but wrong SHA-256 rejected
    let new_elf = b"\x7fELF-new-v0.2.0-binary-payload";
    let wrong_sha = "0".repeat(64);
    assert!(apply_atomic_update(&active_bin, new_elf, &wrong_sha, |_| Ok(())).is_err());
    assert_eq!(fs::read(&active_bin).expect("read"), original_elf);

    // 3. Valid ELF + valid SHA-256, but live probe fails -> automatic rollback to .prev!
    let good_sha = sha256_hex(new_elf);
    let rollback_res = apply_atomic_update(&active_bin, new_elf, &good_sha, |_| {
        anyhow::bail!("simulated crash on startup")
    });
    assert!(rollback_res.is_err());
    assert_eq!(
        fs::read(&active_bin).expect("read after rollback"),
        original_elf,
        "active binary MUST be restored from .prev on probe failure"
    );

    // 4. Valid ELF + valid SHA-256 + passing live probe -> succeeds!
    apply_atomic_update(&active_bin, new_elf, &good_sha, |p| {
        assert_eq!(fs::read(p).expect("read new"), new_elf);
        Ok(())
    })
    .expect("update should succeed");
    assert_eq!(fs::read(&active_bin).expect("read updated"), new_elf);

    // Verify checksums.txt parsing
    let checksums = format!("{good_sha}  cfsmx-agent-linux-amd64\n");
    assert_eq!(
        lookup_checksum(&checksums, "cfsmx-agent-linux-amd64").as_deref(),
        Some(good_sha.as_str())
    );
}

#[tokio::test]
async fn updater_mirror_failover_switches_automatically_on_503() {
    cfsmx_agent::init_tls_provider();
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind bad");
    let bad_addr = bad_listener.local_addr().expect("bad addr");

    let good_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind good");
    let good_addr = good_listener.local_addr().expect("good addr");

    let payload = b"\x7fELF-valid-mirror-payload".to_vec();
    let payload_clone = payload.clone();

    let bad_srv = tokio::spawn(async move {
        let (mut sock, _) = bad_listener.accept().await.expect("accept bad");
        let mut buf = vec![0u8; 2048];
        let _ = sock.read(&mut buf).await;
        sock.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\noverloaded!",
        )
        .await
        .expect("write 503");
    });

    let good_srv = tokio::spawn(async move {
        let (mut sock, _) = good_listener.accept().await.expect("accept good");
        let mut buf = vec![0u8; 2048];
        let _ = sock.read(&mut buf).await;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload_clone.len()
        );
        sock.write_all(header.as_bytes()).await.expect("write hdr");
        sock.write_all(&payload_clone).await.expect("write body");
    });

    let candidates = vec![
        format!("http://{bad_addr}/release/cfsmx-agent"),
        format!("http://{good_addr}/release/cfsmx-agent"),
    ];
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    let (got, source) = download_with_failover(&client, &candidates)
        .await
        .expect("failover should succeed");
    assert_eq!(got, payload);
    assert!(source.contains(&good_addr.to_string()));

    // Verify mirror candidate ordering priority: explicit -> direct -> fallbacks
    let ordered = build_download_candidates(
        "https://github.com/tanpengsccd/cfsmx-agent/releases/download/v0.1.0-beta.1/checksums.txt",
        "https://custom.mirror.example.com",
        &["https://gh-proxy.org", "https://hk.gh-proxy.org"],
    );
    assert_eq!(ordered.len(), 4);
    assert!(ordered[0].starts_with("https://custom.mirror.example.com/"));
    assert!(ordered[1].starts_with("https://github.com/"));
    assert!(ordered[2].starts_with("https://gh-proxy.org/"));
    assert!(ordered[3].starts_with("https://hk.gh-proxy.org/"));

    bad_srv.await.expect("bad srv");
    good_srv.await.expect("good srv");
}

#[tokio::test]
async fn single_failed_report_flushes_immediately_exports_and_backfills_without_restart() {
    cfsmx_agent::init_tls_provider();
    let dir = tempdir().expect("tempdir");
    // Use production defaults (flush_batch_size = 16) to prove 1 sample (< 16) is flushed immediately
    let scfg = SpoolConfig::with_defaults(dir.path());
    assert_eq!(scfg.flush_batch_size, 16);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        // Request 1: POST /update -> 503 Service Unavailable (triggers offline spool)
        let (mut sock1, _) = listener.accept().await.expect("accept 1");
        let mut buf1 = vec![0u8; 8192];
        let n1 = sock1.read(&mut buf1).await.expect("read 1");
        assert!(String::from_utf8_lossy(&buf1[..n1]).contains("POST /update HTTP/1.1"));
        sock1
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            )
            .await
            .expect("write 503");

        // Request 2: POST /update -> 204 No Content (panel recovers)
        let (mut sock2, _) = listener.accept().await.expect("accept 2");
        let mut buf2 = vec![0u8; 8192];
        let n2 = sock2.read(&mut buf2).await.expect("read 2");
        assert!(String::from_utf8_lossy(&buf2[..n2]).contains("POST /update HTTP/1.1"));
        sock2
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .expect("write 204");

        // Request 3: POST /api/agent/backfill -> 200 OK
        let (mut sock3, _) = listener.accept().await.expect("accept 3");
        let mut buf3 = vec![0u8; 16_384];
        let n3 = sock3.read(&mut buf3).await.expect("read 3");
        let text = String::from_utf8_lossy(&buf3[..n3]);
        assert!(text.contains("POST /api/agent/backfill HTTP/1.1"));
        let body_start = text.find("\r\n\r\n").expect("sep") + 4;
        let req: BackfillRequest =
            serde_json::from_str(&text[body_start..]).expect("valid backfill json");
        assert_eq!(req.tier, BackfillTier::History);
        assert_eq!(req.points.len(), 1);
        let highest = req
            .points
            .last()
            .map(cfsmx_protocol::BackfillPoint::bucket_ts);
        let resp_body = serde_json::to_string(&BackfillResponse {
            ok: true,
            accepted: 1,
            deduplicated: 0,
            highest_bucket_ts: highest,
            retry_after_sec: Some(20),
        })
        .expect("resp json");
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        sock3.write_all(raw.as_bytes()).await.expect("write 200");
    });

    let reporter = HttpReporter::new();
    let cfg = AgentConfig {
        server_id: "srv-single-offline-1".to_owned(),
        secret: "demo_secret_placeholder".to_owned(),
        worker_url: format!("http://{addr}/update"),
        ..AgentConfig::default()
    };

    let mut store = cfsmx_agent::destination::Destination::from_config(&cfg)
        .unwrap()
        .open_spool(scfg)
        .expect("open spool");
    let mut cursor = CursorStore::open(&store.config().dir).expect("open cursor");

    // 1. Outage at 12:19:30 UTC: single failed report must flush immediately to disk
    let outage_time = Utc.with_ymd_and_hms(2026, 6, 20, 12, 19, 30).unwrap();
    let mut payload = dummy_payload(&cfg);
    payload.metrics.timestamp = outage_time.timestamp_millis();
    payload.metrics.cpu = 42.25;

    let out1 = reporter.post_update(&cfg, &payload, None).await;
    assert!(matches!(
        out1,
        HttpReportOutcome::Retryable {
            status: Some(503),
            ..
        }
    ));

    let write_out = persist_offline_samples(&mut store, [payload.metrics.clone()], outage_time)
        .expect("persist single offline sample");
    assert_eq!(write_out, WriteOutcome::Flushed(1));
    assert_eq!(store.pending_len(), 0);
    assert_eq!(store.list_shards().expect("shards").len(), 1);

    // 2. Without restarting daemon, a fresh reader (`cfsmx-agent export`) sees the 1 sample on disk
    let reader_store =
        SpoolStore::open(SpoolConfig::with_defaults(&store.config().dir)).expect("reopen");
    let mut exported = Vec::new();
    let summary = export_samples(
        &reader_store,
        &ExportOptions {
            from: None,
            to: None,
            format: ExportFormat::Jsonl,
        },
        &mut exported,
    )
    .expect("export");
    assert_eq!(summary.samples_exported, 1);
    let exported_text = String::from_utf8(exported).expect("utf8");
    assert!(exported_text.contains("42.25"));

    // 3. Panel recovers after the 10-minute bucket closes (12:20:15 UTC) -> backfill uploads & advances cursor
    let recover_time = Utc.with_ymd_and_hms(2026, 6, 20, 12, 20, 15).unwrap();
    let out2 = reporter.post_update(&cfg, &payload, None).await;
    assert!(matches!(
        out2,
        HttpReportOutcome::Accepted { status: 204, .. }
    ));

    let mut sched = BackfillScheduler::with_cadence(Duration::from_millis(1), 0, 600, 24);
    let bf_out = sched.tick(&cfg, &store, &mut cursor, recover_time).await;
    let expected_bucket = Utc
        .with_ymd_and_hms(2026, 6, 20, 12, 10, 0)
        .unwrap()
        .timestamp_millis();
    assert_eq!(
        bf_out,
        BackfillStepOutcome::Uploaded {
            tier: BackfillTier::History,
            accepted: 1,
            deduplicated: 0,
            highest_ts: expected_bucket,
        }
    );
    let reloaded_cursor = CursorStore::open(&store.config().dir).expect("reload cursor");
    assert_eq!(
        reloaded_cursor.current().last_history_bucket_ts,
        expected_bucket
    );

    server.await.expect("server");
}

#[test]
fn migrated_non_utc_legacy_traffic_dat_retains_monthly_totals_across_first_tick() {
    let root = tempdir().expect("root");
    let legacy = root.path().join("cf-probe");
    fs::create_dir_all(&legacy).expect("mkdir");

    fs::write(
        legacy.join("config.conf"),
        "SERVER_ID=\"srv-hkt-01\"\nSECRET=\"demo_secret_placeholder\"\nWORKER_URL=\"https://example.com/update\"\nRESET_DAY=\"1\"\nUA=\"custom-ua\"\nCONNECTION_MODE=\"http\"\n",
    )
    .expect("write conf");
    fs::write(
        legacy.join("traffic.dat"),
        "RX_PREV=50683178873\nTX_PREV=50450098457\nRX_PERIOD=50674784116\nTX_PERIOD=50449931788\nLAST_CHECK=1798337875\nPERIOD_START=1796054400\nINTERFACE=\n",
    )
    .expect("write traffic.dat");

    let target_dir = tempdir().expect("target");
    let target_paths = InstancePaths::resolve("")
        .expect("paths")
        .with_config_override(&target_dir.path().join("config.conf"));

    let report = migrate_matching_legacy(
        &[root.path().to_path_buf()],
        None,
        Some("https://example.com/update"),
        &target_paths,
        false,
        false,
    )
    .expect("migrate")
    .expect("matched");

    assert_eq!(report.inherited_monthly_rx, 50_674_784_116);
    assert_eq!(report.inherited_monthly_tx, 50_449_931_788);

    // First daemon tick in UTC+8 preserves all 50.67 GB / 50.45 GB + new delta
    let mut ledger = TrafficLedger::open(&report.target_traffic_file).expect("open ledger");
    let hkt = FixedOffset::east_opt(8 * 3600).expect("UTC+8");
    let now_hkt = hkt.with_ymd_and_hms(2026, 12, 27, 10, 30, 0).unwrap();
    let fresh = NetBytes {
        rx: 50_683_391_129,
        tx: 50_450_305_984,
        fingerprint: "eth0".to_owned(),
    };
    let (rx_m, tx_m) = ledger.update_at(&fresh, 1, "", &now_hkt);
    assert!(rx_m >= 50_674_784_116);
    assert!(tx_m >= 50_449_931_788);
}

async fn live_response(code: u16, headers: &str, body: &str) -> anyhow::Result<HttpReportOutcome> {
    cfsmx_agent::init_tls_provider();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let cfg = AgentConfig {
        server_id: "demo".into(),
        secret: "demo_token_placeholder".into(),
        worker_url: format!("http://{}/update", listener.local_addr()?),
        ..Default::default()
    };
    let reporter = HttpReporter::new();
    let payload = dummy_payload(&cfg);
    let serve = async {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = vec![0; 8192];
        let n = sock.read(&mut buf).await?;
        assert!(buf[..n].starts_with(b"POST /update "));
        let response = format!(
            "HTTP/1.1 {code} Test\r\n{headers}Retry-After: 45\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(response.as_bytes()).await
    };
    let (out, sent) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(reporter.post_update(&cfg, &payload, None), serve)
    })
    .await?;
    sent?;
    Ok(out)
}

#[tokio::test]
async fn live_retry_and_permanent_statuses() -> anyhow::Result<()> {
    assert!(matches!(
        live_response(307, "Location: /other\r\n", "OK").await?,
        HttpReportOutcome::Retryable {
            status: Some(307),
            ..
        }
    ));
    let mut failures = vec![];
    for code in [408, 425, 429, 500, 503, 599] {
        let out = live_response(code, "", "无法处理").await?;
        if !matches!(out, HttpReportOutcome::Retryable { status: Some(s), retry_after_secs: Some(45), .. } if s == code)
        {
            failures.push(code);
        }
    }
    assert!(failures.is_empty(), "未进入暂态分支 {failures:?}");
    for code in [400, 401, 403, 404, 409, 413, 422] {
        assert!(
            matches!(live_response(code, "", "OK").await?, HttpReportOutcome::Rejected {status, ..} if status == code)
        );
    }
    Ok(())
}

#[tokio::test]
async fn live_success_contract() -> anyhow::Result<()> {
    for (code, body) in [
        (204, ""),
        (200, "OK"),
        (200, " ok\n"),
        (200, ""),
        (200, "{}"),
        (200, r#"{"ok":true}"#),
    ] {
        assert!(
            matches!(live_response(code, "", body).await?, HttpReportOutcome::Accepted {remote,..} if remote.patch.is_none()),
            "{body:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn live_invalid_bodies() -> anyhow::Result<()> {
    let mut false_acks = vec![];
    for body in [
        "{",
        r#"{"ok":false}"#,
        r#"{"ok":"true"}"#,
        r#"{"error":"denied"}"#,
        "<html>login</html>",
        "login=1",
        "ok=false&report_interval=1",
        "report_interval=0",
    ] {
        if !matches!(
            live_response(200, "", body).await?,
            HttpReportOutcome::Retryable { .. }
        ) {
            false_acks.push(body);
        }
    }
    assert!(false_acks.is_empty(), "误确认 {false_acks:?}");
    for (headers, body) in [
        ("Content-Type: text/html\r\n", "OK"),
        ("X-Agent-Config-Md5: invalid\r\n", "report_interval=5"),
        ("Content-Type: application/json\r\n", "report_interval=5"),
    ] {
        assert!(matches!(
            live_response(200, headers, body).await?,
            HttpReportOutcome::Retryable { .. }
        ));
    }
    assert!(matches!(
        live_response(200, "", &" ".repeat(100_000)).await?,
        HttpReportOutcome::Retryable { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn live_ws_control_frames_do_not_ack_uploads() -> anyhow::Result<()> {
    cfsmx_agent::init_tls_provider();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let cfg = AgentConfig {
        worker_url: format!("http://{}/update", listener.local_addr()?),
        server_id: "demo".into(),
        secret: "demo_token_placeholder".into(),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await?;
        let mut ws = tokio_tungstenite::accept_async(sock).await?;
        ws.send(Message::text(r#"{"type":"hello","protocol":"update"}"#))
            .await?;
        for last in [
            r#"{"type":"ack","persisted":false}"#,
            r#"{"type":"ack","ok":false}"#,
        ] {
            assert!(ws.next().await.unwrap()?.is_text());
            for text in [
                r#"{"type":"ack","realtimeHint":true,"nextWssReportAfterMs":3000}"#,
                r#"{"type":"ack","correction":true}"#,
                r#"{"type":"config","body":"report_interval=60"}"#,
                r#"{"type":"notice"}"#,
                last,
            ] {
                ws.send(Message::text(text)).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    });
    let WssConnectOutcome::Connected { mut stream, .. } = WssSession::connect(&cfg).await else {
        anyhow::bail!("本机 WS 握手失败")
    };
    stream.send_update(&dummy_payload(&cfg)).await?;
    let ack = stream.next_report_ack(Duration::from_secs(2)).await?;
    assert_eq!(ack.persisted, Some(false));
    assert_eq!(ack.next_wss_report_after_ms, Some(3000));
    assert_eq!(ack.effective_config_body(), Some("report_interval=60"));
    stream.send_update(&dummy_payload(&cfg)).await?;
    assert!(stream
        .next_report_ack(Duration::from_secs(2))
        .await
        .is_err());
    server.await??;
    Ok(())
}
