//! 实际本机 HTTP、磁盘故障与灰度升级回归。

use cfsmx_agent::backfill::{BackfillScheduler, BackfillStepOutcome};
use cfsmx_agent::destination::Destination;
use cfsmx_agent::paths::InstancePaths;
use cfsmx_collect::{NetBytes, TrafficLedger};
use cfsmx_protocol::{AgentConfig, BackfillRequest, BackfillTier, MetricSample};
use cfsmx_spool::{CursorStore, SpoolConfig, SpoolStore};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use std::fs;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn instant() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 27, 3, 0, 0).unwrap()
}

fn sample(at: DateTime<Utc>) -> MetricSample {
    MetricSample {
        timestamp: at.timestamp_millis(),
        cpu: 11.5,
        ..MetricSample::default()
    }
}

async fn panel() -> std::io::Result<(TcpListener, AgentConfig)> {
    cfsmx_agent::init_tls_provider();
    let socket = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let cfg = AgentConfig {
        server_id: "demo".into(),
        secret: "demo_token_placeholder".into(),
        worker_url: format!("http://{}/update", socket.local_addr()?),
        ..AgentConfig::default()
    };
    Ok((socket, cfg))
}

async fn receive(listener: &TcpListener) -> anyhow::Result<(TcpStream, BackfillRequest)> {
    tokio::time::timeout(Duration::from_secs(5), receive_request(listener)).await?
}

// 调度器测试会主动推进 Tokio 时钟，服务端不能跨越模拟的退避计时。
async fn receive_request(listener: &TcpListener) -> anyhow::Result<(TcpStream, BackfillRequest)> {
    let (mut stream, _) = listener.accept().await?;
    let mut buf = Vec::new();
    loop {
        assert!(stream.read_buf(&mut buf).await? > 0);
        if let Some(pos) = buf.windows(4).position(|s| s == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            assert!(head.starts_with("post /api/agent/backfill "));
            assert!(head.contains(&format!(
                "x-agent-config-schema: {}",
                cfsmx_protocol::AGENT_CONFIG_SCHEMA_VERSION
            )));
            let size: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .ok_or_else(|| anyhow::anyhow!("missing content length"))?
                .parse()?;
            if buf.len() >= pos + 4 + size {
                let req: BackfillRequest = serde_json::from_slice(&buf[pos + 4..])?;
                assert!(req.skip_alerts);
                assert_eq!(req.schema_version, 1);
                return Ok((stream, req));
            }
        }
    }
}

async fn reply(mut stream: TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {code} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(msg.as_bytes()).await
}

fn ack(count: usize, dedup: usize, highest: i64) -> String {
    serde_json::json!({"ok":true,"accepted":count,"deduplicated":dedup,"highest_bucket_ts":highest,"retry_after_sec":0}).to_string()
}

#[tokio::test]
async fn strict_ack_and_idempotent_replay() {
    let dir = tempdir().expect("temp");
    let now = instant();
    let (listener, cfg) = panel().await.expect("本机 HTTP");
    let mut store = Destination::from_config(&cfg)
        .unwrap()
        .open_spool(SpoolConfig::with_defaults(dir.path()))
        .expect("store");
    for mins in [10, 20, 15] {
        store
            .push(sample(now - TimeDelta::minutes(mins)), now)
            .expect("push");
    }
    store.flush_at(now).expect("flush");
    let high = (now - TimeDelta::minutes(10)).timestamp_millis();
    let invalid = vec![
        String::new(),
        "{".into(),
        "{}".into(),
        ack(2, 0, high).replace("true", "false"),
        ack(2, 0, high).replace("\"deduplicated\":0,", ""),
        ack(1, 0, high),
        ack(3, 0, high),
        ack(1, 2, high),
        ack(2, 0, high - 600_000),
        ack(2, 0, high + 600_000),
        ack(2, 0, high).replace(&high.to_string(), "null"),
        ack(usize::MAX, 1, high),
    ];
    let n = invalid.len();
    let host = tokio::spawn(async move {
        for body in invalid.into_iter().chain([ack(0, 2, high)]) {
            let (stream, req) = receive(&listener).await.expect("本机 HTTP");
            assert_eq!(req.points.len(), 2);
            assert_eq!(req.points[0].bucket_ts(), high - 600_000);
            assert_eq!(req.points[1].bucket_ts(), high);
            reply(stream, 200, &body).await.expect("本机 HTTP");
        }
    });
    for i in 0..=n {
        let mut cursor = CursorStore::open(&store.config().dir).expect("cursor");
        let event = BackfillScheduler::new()
            .tick(&cfg, &store, &mut cursor, now)
            .await;
        if i < n {
            assert!(
                matches!(event, BackfillStepOutcome::Backoff { .. }),
                "bad response {i}: {event:?}"
            );
            assert_eq!(cursor.current().last_history_bucket_ts, 0);
            assert!(!store.config().dir.join("cursor.json").exists());
        } else {
            assert!(matches!(
                event,
                BackfillStepOutcome::Uploaded {
                    deduplicated: 2,
                    ..
                }
            ));
            assert_eq!(cursor.current().last_history_bucket_ts, high);
        }
    }
    host.await.expect("host");
}

#[test]
fn cursor_commit_is_durable_before_visible() {
    let dir = tempdir().expect("temp");
    let mut cursor = CursorStore::open(dir.path()).expect("cursor");
    let path = dir.path().join("cursor.json");
    fs::create_dir(&path).expect("inject");
    assert!(cursor.advance_history(600_000).is_err());
    assert!(cursor.advance_daily_rollup(86_400_000).is_err());
    assert_eq!(cursor.current().last_history_bucket_ts, 0);
    assert_eq!(cursor.current().last_daily_rollup_ts, 0);
    fs::remove_dir(&path).expect("heal");
    cursor.advance_history(600_000).expect("retry");
    cursor.advance_history(1).expect("stale");
    cursor.advance_daily_rollup(86_400_000).expect("retry");
    assert_eq!(
        CursorStore::open(dir.path()).expect("reopen").current(),
        cursor.current()
    );
    fs::write(&path, "{").expect("damage");
    let replay = CursorStore::open(dir.path()).expect("replay");
    assert_eq!(replay.current().last_history_bucket_ts, 0);
    assert!(dir.path().join("corrupt").is_dir());
}

#[test]
fn ledger_retry_and_corrupt_recovery_keep_month() {
    let dir = tempdir().expect("temp");
    let path = dir.path().join("traffic.json");
    let mut ledger = TrafficLedger::open(&path).expect("ledger");
    let bytes = |rx| NetBytes {
        rx,
        tx: rx * 2,
        fingerprint: "demo".into(),
    };
    ledger.update_at(&bytes(100), 1, "", &instant());
    ledger.update_at(&bytes(150), 1, "", &instant());
    ledger.flush().expect("first");
    fs::remove_file(&path).expect("remove fixture");
    fs::create_dir(&path).expect("inject");
    ledger.update_at(&bytes(200), 1, "", &instant());
    assert!(ledger.flush().is_err());
    assert_eq!(ledger.update_at(&bytes(225), 1, "", &instant()), (125, 250));
    fs::remove_dir(&path).expect("heal");
    ledger.flush().expect("retry");
    assert_eq!(
        TrafficLedger::open(&path).expect("reopen").state(),
        ledger.state()
    );
    fs::write(&path, "{").expect("damage");
    let mut restored = TrafficLedger::open(&path).expect("backup");
    assert_eq!(
        restored.update_at(&bytes(240), 1, "", &instant()),
        (140, 280)
    );
    assert!(dir.path().join("corrupt").is_dir());
    let next = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(restored.update_at(&bytes(245), 1, "", &next), (5, 10));
}

#[test]
fn config_override_preserves_default_and_custom_paths() {
    let dir = tempdir().expect("temp");
    let mut paths = InstancePaths::resolve("demo").expect("paths");
    let config = dir.path().join("etc/config.conf");
    paths.config_dir = dir.path().join("etc");
    paths.config_file = config.clone();
    paths.spool_dir = dir.path().join("state/spool");
    assert_eq!(
        paths.clone().with_config_override(&config).spool_dir,
        paths.spool_dir
    );
    assert_eq!(
        paths
            .with_config_override(&dir.path().join("other/demo.conf"))
            .spool_dir,
        dir.path().join("other/spool")
    );
}

#[cfg(unix)]
#[test]
fn private_files_do_not_follow_links_or_touch_neighbors() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempdir().expect("temp");
    let d = dir.path();
    let now = instant();
    let unrelated = d.join("notes");
    fs::write(&unrelated, "unchanged").expect("file");
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o644)).expect("permissions");
    let shard = d.join("2026-12-27.jsonl.gz");
    let mut store = SpoolStore::open(SpoolConfig::with_defaults(d)).expect("open");
    store.push(sample(now), now).expect("push");
    assert_eq!(
        store.flush_at(now).expect("flush"),
        cfsmx_spool::WriteOutcome::Flushed(1)
    );
    let mut cursor = CursorStore::open(d).expect("cursor");
    cursor.advance_history(600_000).expect("commit");
    let config = d.join("config.conf");
    cfsmx_agent::config_store::write_config(&config, &AgentConfig::default()).expect("config");
    let mut ledger = TrafficLedger::open(d.join("traffic.json")).expect("ledger");
    ledger.update_at(&NetBytes::default(), 1, "", &now);
    ledger.flush().expect("save");
    let mode =
        |p: &std::path::Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    for name in [
        "2026-12-27.jsonl.gz",
        "cursor.json",
        "traffic.json",
        "traffic.json.bak",
        "config.conf",
    ] {
        assert_eq!(mode(&d.join(name)), 0o600, "{name}");
    }
    for name in [
        "2026-12-27.jsonl.gz",
        "cursor.json",
        "traffic.json",
        "traffic.json.bak",
    ] {
        fs::set_permissions(d.join(name), fs::Permissions::from_mode(0o644)).expect("legacy");
    }
    let corrupt = d.join("corrupt");
    fs::create_dir(&corrupt).expect("old quarantine");
    let archived = corrupt.join("2026-12-27.jsonl.gz.1700000000");
    let neighbor = corrupt.join("notes.1700000000");
    for name in [&archived, &neighbor] {
        fs::write(name, "old").expect("fixture");
        fs::set_permissions(name, fs::Permissions::from_mode(0o644)).expect("permissions");
    }
    store.protect_shards().expect("repair");
    assert_eq!(mode(&archived), 0o600);
    assert_eq!(mode(&neighbor), 0o644);
    TrafficLedger::open(d.join("traffic.json")).expect("repair");
    for name in [
        "2026-12-27.jsonl.gz",
        "cursor.json",
        "traffic.json",
        "traffic.json.bak",
    ] {
        assert_eq!(mode(&d.join(name)), 0o600);
    }
    fs::remove_file(&shard).expect("remove");
    symlink(&unrelated, &shard).expect("link");
    store.push(sample(now), now).expect("push");
    assert!(store.flush_at(now).is_err());
    fs::remove_file(&shard).expect("unlink");
    fs::hard_link(&unrelated, &shard).expect("hard link");
    store.push(sample(now), now).expect("push");
    assert!(store.flush_at(now).is_err());
    assert_eq!(fs::read_to_string(&unrelated).expect("notes"), "unchanged");
    assert_eq!(mode(&unrelated), 0o644);
}

#[tokio::test]
async fn large_shard_idle_then_append_rotate_close_and_age() {
    let dir = tempdir().expect("temp");
    let now = instant();
    let mut scfg = SpoolConfig::with_defaults(dir.path());
    scfg.flush_batch_size = 20_000;
    let (listener, cfg) = panel().await.expect("本机 HTTP");
    let owner = Destination::from_config(&cfg).unwrap();
    let mut spool = owner.open_spool(scfg.clone()).expect("store");
    let mut cursor = CursorStore::open(&spool.config().dir).expect("cursor");
    for i in 0..10_000 {
        let mut point = sample(now + TimeDelta::milliseconds(i));
        point.net_rx = i as u64;
        spool.push(point, now).expect("push");
    }
    spool.flush_at(now).expect("member 1");
    let mut sched = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 24);
    let start = std::time::Instant::now();
    assert_eq!(
        sched.tick(&cfg, &spool, &mut cursor, now).await,
        BackfillStepOutcome::Idle
    );
    let cold = start.elapsed();
    assert_eq!(sched.shard_reads(), 1);
    let warm = std::time::Instant::now();
    for i in 1..=12 {
        assert_eq!(
            sched
                .tick(&cfg, &spool, &mut cursor, now + TimeDelta::seconds(i))
                .await,
            BackfillStepOutcome::Idle
        );
    }
    let idle = warm.elapsed();
    assert_eq!(sched.shard_reads(), 1, "空闲重复读取");
    eprintln!("10000 samples, cold {cold:?}, 12 idle ticks {idle:?}");
    assert!(idle < cold * 4, "repeated decode");
    let mut writer = owner.open_spool(scfg).expect("external writer");
    writer
        .push(sample(now + TimeDelta::seconds(50)), now)
        .expect("push");
    writer.flush_at(now).expect("member 2");
    let host = tokio::spawn(async move {
        for (i, count) in [10001, 1, 10001].into_iter().enumerate() {
            let (stream, req) = receive(&listener).await.expect("本机 HTTP");
            assert_eq!(req.points.len(), 1);
            assert_eq!(
                req.tier,
                if i == 2 {
                    BackfillTier::DailyRollup
                } else {
                    BackfillTier::History
                }
            );
            let point = &req.points[0];
            assert_eq!(
                serde_json::to_value(point).expect("point")["sample_count"],
                count
            );
            reply(stream, 200, &ack(1, 0, point.bucket_ts()))
                .await
                .expect("本机 HTTP");
        }
    });
    let close = now + TimeDelta::minutes(10);
    assert_eq!(
        sched
            .tick(
                &cfg,
                &spool,
                &mut cursor,
                close - TimeDelta::milliseconds(1)
            )
            .await,
        BackfillStepOutcome::Idle
    );
    assert!(matches!(
        sched.tick(&cfg, &spool, &mut cursor, close).await,
        BackfillStepOutcome::Uploaded { .. }
    ));
    let tomorrow = now + TimeDelta::days(1);
    writer.push(sample(tomorrow), tomorrow).expect("rotate");
    writer.flush_at(tomorrow).expect("flush");
    assert!(matches!(
        sched
            .tick(&cfg, &spool, &mut cursor, tomorrow + TimeDelta::minutes(10))
            .await,
        BackfillStepOutcome::Uploaded { .. }
    ));
    let midnight = now + TimeDelta::days(8) - TimeDelta::hours(3);
    assert_eq!(
        sched
            .tick(
                &cfg,
                &spool,
                &mut cursor,
                midnight - TimeDelta::milliseconds(1)
            )
            .await,
        BackfillStepOutcome::Idle
    );
    assert!(matches!(
        sched.tick(&cfg, &spool, &mut cursor, midnight).await,
        BackfillStepOutcome::Uploaded {
            tier: BackfillTier::DailyRollup,
            ..
        }
    ));
    host.await.expect("host");
}

#[tokio::test]
async fn permanent_and_transient_errors_are_panel_scoped() {
    let dir = tempdir().expect("temp");
    let (listener, cfg) = panel().await.expect("本机 HTTP");
    let mut spool = Destination::from_config(&cfg)
        .unwrap()
        .open_spool(SpoolConfig::with_defaults(dir.path()))
        .expect("store");
    let now = instant();
    let point = now - TimeDelta::minutes(10);
    spool.push(sample(point), now).expect("push");
    spool.flush_at(now).expect("flush");
    let mut cursor = CursorStore::open(&spool.config().dir).expect("cursor");
    let (second, other) = panel().await.expect("本机 HTTP");
    let host = tokio::spawn(async move {
        for code in [400, 401, 403, 422, 404, 405, 408, 429, 503] {
            let (stream, _) = receive(&listener).await.expect("本机 HTTP");
            reply(stream, code, "{}").await.expect("本机 HTTP");
        }
        let (stream, _) = receive(&second).await.expect("本机 HTTP");
        reply(stream, 200, &ack(1, 0, point.timestamp_millis()))
            .await
            .expect("本机 HTTP");
    });
    let mut last = BackfillScheduler::new();
    for status in [400, 401, 403, 422, 404, 405, 408, 429, 503] {
        let mut scheduler = BackfillScheduler::new();
        let result = scheduler.tick(&cfg, &spool, &mut cursor, now).await;
        match status {
            404 | 405 => assert_eq!(result, BackfillStepOutcome::UnsupportedPanel),
            408 | 429 | 503 => assert!(matches!(
                result,
                BackfillStepOutcome::Backoff {
                    retry_after_secs: 60
                }
            )),
            _ => assert!(matches!(
                result,
                BackfillStepOutcome::Backoff {
                    retry_after_secs: 21600
                }
            )),
        }
        assert_eq!(
            scheduler.tick(&cfg, &spool, &mut cursor, now).await,
            BackfillStepOutcome::Deferred
        );
        assert_eq!(cursor.current().last_history_bucket_ts, 0);
        last = scheduler;
    }
    let mut second_spool = Destination::from_config(&other)
        .unwrap()
        .open_spool(SpoolConfig::with_defaults(dir.path()))
        .expect("store");
    second_spool
        .write_batch_at([sample(point)], now)
        .expect("write");
    let mut second_cursor = CursorStore::open(&second_spool.config().dir).expect("cursor");
    assert!(matches!(
        last.tick(&other, &second_spool, &mut second_cursor, now)
            .await,
        BackfillStepOutcome::Uploaded { .. }
    ));
    host.await.expect("host");
}

#[tokio::test]
async fn retries_replay_only_the_first_uncommitted_bucket() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let (listener, cfg) = panel().await?;
    let mut spool = Destination::from_config(&cfg)
        .unwrap()
        .open_spool(SpoolConfig::with_defaults(root.path()))?;
    let mut cursor = CursorStore::open(&spool.config().dir)?;
    for mins in [10, 20] {
        spool.push(sample(now - TimeDelta::minutes(mins)), now)?;
    }
    spool.flush_at(now)?;
    let first = (now - TimeDelta::minutes(20)).timestamp_millis();
    let host = tokio::spawn(async move {
        for (i, code) in [422, 429, 204, 200, 200, 200].into_iter().enumerate() {
            let (mut stream, req) = receive_request(&listener).await?;
            let ts = if i == 5 { first + 600_000 } else { first };
            assert_eq!(req.points.len(), 1);
            assert_eq!(req.points[0].bucket_ts(), ts);
            if code == 429 {
                stream.write_all(b"HTTP/1.1 429 Test\r\nRetry-After: 45\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            } else {
                let body = match i {
                    3 | 5 => ack(1, 0, ts),
                    4 => ack(0, 1, ts),
                    _ => String::new(),
                };
                reply(stream, code, &body).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    });
    let mut sched = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 1);
    let path = spool.config().dir.join("cursor.json");
    for (i, expected) in [21600, 45, 120, 240].into_iter().enumerate() {
        if i == 3 {
            fs::create_dir(&path)?;
        }
        assert_eq!(
            sched.tick(&cfg, &spool, &mut cursor, now).await,
            BackfillStepOutcome::Backoff {
                retry_after_secs: expected
            }
        );
        if i == 3 {
            fs::remove_dir(&path)?;
        }
        assert_eq!(cursor.current().last_history_bucket_ts, 0);
        assert_eq!(
            sched.tick(&cfg, &spool, &mut cursor, now).await,
            BackfillStepOutcome::Deferred
        );
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(expected + 1)).await;
        tokio::time::resume();
    }
    assert!(matches!(
        sched.tick(&cfg, &spool, &mut cursor, now).await,
        BackfillStepOutcome::Uploaded {
            accepted: 0,
            deduplicated: 1,
            ..
        }
    ));
    assert_eq!(sched.shard_reads(), 1);
    let mut resumed = CursorStore::open(&spool.config().dir)?;
    assert_eq!(resumed.current().last_history_bucket_ts, first);
    let mut fresh = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 1);
    assert!(matches!(
        fresh.tick(&cfg, &spool, &mut resumed, now).await,
        BackfillStepOutcome::Uploaded { accepted: 1, .. }
    ));
    assert_eq!(resumed.current().last_history_bucket_ts, first + 600_000);
    assert_eq!(
        fresh.tick(&cfg, &spool, &mut resumed, now).await,
        BackfillStepOutcome::Idle
    );
    host.await??;
    Ok(())
}

#[test]
fn explicit_spool_overrides_local_config_and_export_reads_its_members() -> anyhow::Result<()> {
    use cfsmx_agent::config_store::{read_config, write_config};
    use std::process::Command;
    let root = tempdir()?;
    let config = root.path().join("config.conf");
    let mut cfg = AgentConfig::default();
    let md5 = cfsmx_protocol::compute_config_md5(&cfg);
    cfg.spool_dir = Some("local state".into());
    assert_eq!(cfsmx_protocol::compute_config_md5(&cfg), md5);
    write_config(&config, &cfg)?;
    assert_eq!(read_config(&config)?.spool_dir, cfg.spool_dir);
    let local = InstancePaths::for_command("demo", Some(&config), None)?;
    let manual = root.path().join("manual");
    assert_eq!(local.spool_dir, root.path().join("local state"));
    assert_eq!(
        InstancePaths::for_command("demo", Some(&config), Some(&manual))?.spool_dir,
        manual
    );
    let relative = std::path::Path::new("manual");
    assert_eq!(
        InstancePaths::for_command("demo", Some(&config), Some(relative))?.spool_dir,
        std::env::current_dir()?.join(relative)
    );
    let mut spool = SpoolStore::open(SpoolConfig::with_defaults(&local.spool_dir))?;
    for i in 0..2 {
        spool.push(sample(instant() + TimeDelta::seconds(i)), instant())?;
        spool.flush_at(instant())?;
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cfsmx-agent"));
    cmd.args(["export", "--config"]).arg(&config);
    let export = cmd.output()?;
    assert!(export.status.success());
    assert_eq!(String::from_utf8(export.stdout)?.lines().count(), 2);
    let empty = cmd.arg("--spool-dir").arg(manual).output()?;
    assert!(empty.status.success());
    assert_eq!(empty.stdout.len(), 0);
    #[cfg(windows)]
    {
        let default = InstancePaths::resolve("demo")?;
        assert_eq!(default.spool_dir, default.config_dir.join("spool"));
        assert_eq!(
            default.clone().with_config_override(&default.config_file),
            default
        );
    }
    Ok(())
}

#[test]
fn history_and_daily_cover_utc_date_edges() -> anyhow::Result<()> {
    use cfsmx_spool::{build_daily_rollup_batches, build_history_batches};
    let d = tempdir()?;
    let now = instant() - TimeDelta::hours(3) - TimeDelta::milliseconds(1);
    let today = now.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc();
    let mut cfg = SpoolConfig::with_defaults(d.path());
    cfg.max_age_days = 370;
    let mut spool = SpoolStore::open(cfg)?;
    for age in [0, 7, 8, 365, 366, 367] {
        spool.push(sample(today - TimeDelta::days(age)), now)?;
    }
    spool.flush_at(now)?;
    let hist = build_history_batches(&spool, now, 0, 600, 24)?;
    let daily = build_daily_rollup_batches(&spool, now, 0, 24)?;
    assert_eq!(hist[0].len(), 2);
    assert_eq!(daily[0].len(), 2);
    assert_eq!(
        hist[0][0].bucket_ts(),
        (now - TimeDelta::days(8)).timestamp_millis() + 1
    );
    assert_eq!(
        daily[0][0].bucket_ts(),
        (now - TimeDelta::days(366)).timestamp_millis() + 1
    );
    let midnight = now + TimeDelta::milliseconds(1);
    assert_eq!(
        build_history_batches(&spool, midnight, 0, 600, 24)?[0].len(),
        1
    );
    assert_eq!(
        build_daily_rollup_batches(&spool, midnight, 0, 24)?[0].len(),
        3
    );
    Ok(())
}

#[test]
fn retry_failed_member_keeps_only_unwritten_dates() -> anyhow::Result<()> {
    let d = tempdir()?;
    let now = instant();
    let mut store = SpoolStore::open(SpoolConfig::with_defaults(d.path()))?;
    let blocked = d.path().join("2026-12-27.jsonl.gz");
    fs::create_dir(&blocked)?;
    store.push(sample(now - TimeDelta::days(1)), now)?;
    store.push(sample(now), now)?;
    assert!(store.flush_at(now).is_err());
    assert_eq!(store.pending_len(), 1);
    fs::remove_dir(&blocked)?;
    store.flush_at(now)?;
    assert_eq!(store.pending_len(), 0);
    let shards = store.list_shards()?;
    assert_eq!(shards.len(), 2);
    for shard in shards {
        assert_eq!(store.read_shard_resilient(&shard)?.len(), 1);
    }
    Ok(())
}

#[test]
fn billing_restart_across_time_zones() -> anyhow::Result<()> {
    use chrono::FixedOffset;
    let dir = tempdir()?;
    let path = dir.path().join("traffic.json");
    let mut ledger = TrafficLedger::open(&path)?;
    let bytes = |rx| NetBytes {
        rx,
        tx: rx * 2,
        fingerprint: "demo".into(),
    };
    let west = FixedOffset::west_opt(8 * 3600).unwrap();
    let east = FixedOffset::east_opt(8 * 3600).unwrap();
    ledger.update_at(&bytes(10), 1, "", &instant().with_timezone(&west));
    ledger.update_at(
        &bytes(110),
        1,
        "",
        &(instant() + TimeDelta::minutes(1)).with_timezone(&west),
    );
    ledger.flush()?;
    let mut restored = TrafficLedger::open(&path)?;
    assert_eq!(
        restored.update_at(
            &bytes(130),
            1,
            "",
            &(instant() + TimeDelta::minutes(2)).with_timezone(&east)
        ),
        (120, 240)
    );
    Ok(())
}

#[tokio::test]
async fn destination_switch_same_bucket_restarts_progress() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let (listener, mut cfg) = panel().await?;
    let ts = now - TimeDelta::minutes(10);
    let host = tokio::spawn(async move {
        for (id, cpu, at) in [
            ("demo-a", 10.0, ts),
            ("demo-b", 20.0, ts),
            ("demo-a", 30.0, now),
        ] {
            let (stream, request) = receive(&listener).await?;
            check_point(&request, id, cpu, at)?;
            reply(stream, 200, &ack(1, 0, at.timestamp_millis())).await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    for (id, points) in [
        ("demo-a", vec![marked(ts, 10.0), marked(now, 30.0)]),
        ("demo-b", vec![marked(ts, 20.0)]),
        ("demo-a", vec![]),
    ] {
        cfg.server_id = id.into();
        let mut store = offline(root.path(), &cfg)?;
        let mut cursor = CursorStore::open(&store.config().dir)?;
        let later = now + TimeDelta::minutes(10);
        if points.is_empty() {
            assert_eq!(
                cursor.current().last_history_bucket_ts,
                ts.timestamp_millis()
            );
        } else {
            store.write_batch_at(points, later)?;
        }
        let outcome = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 1)
            .tick(&cfg, &store, &mut cursor, later)
            .await;
        assert!(
            matches!(outcome, BackfillStepOutcome::Uploaded { .. }),
            "{id} {outcome:?}"
        );
    }
    host.await??;
    Ok(())
}

fn offline(root: &std::path::Path, cfg: &AgentConfig) -> anyhow::Result<SpoolStore> {
    Ok(Destination::from_config(cfg)
        .ok_or_else(|| anyhow::anyhow!("missing owner"))?
        .open_spool(SpoolConfig::with_defaults(root))?)
}

fn marked(ts: DateTime<Utc>, cpu: f64) -> MetricSample {
    MetricSample { cpu, ..sample(ts) }
}

fn check_point(req: &BackfillRequest, id: &str, cpu: f64, ts: DateTime<Utc>) -> anyhow::Result<()> {
    assert_eq!(req.server_id, id);
    assert_eq!(req.points.len(), 1);
    assert_eq!(req.points[0].bucket_ts(), ts.timestamp_millis());
    assert_eq!(
        serde_json::to_value(&req.points[0])?["cpu_avg"],
        cpu,
        "{id} 收到其他节点的数据"
    );
    Ok(())
}

#[tokio::test]
async fn pending_owner_restart_and_lost_ack() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let (listener, mut cfg) = panel().await?;
    let ts = now - TimeDelta::minutes(10);
    // A 的样本已同步到磁盘，发出前掉电。B 也在同一桶落盘。
    for (id, cpu) in [("demo-a", 10.0), ("demo-b", 20.0)] {
        cfg.server_id = id.into();
        offline(root.path(), &cfg)?.write_batch_at([marked(ts, cpu)], now)?;
    }
    let mut sender = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 1);
    for (id, cpu, lost) in [
        ("demo-b", 20.0, false),
        ("demo-a", 10.0, true),
        ("demo-a", 10.0, false),
    ] {
        cfg.server_id = id.into();
        let store = offline(root.path(), &cfg)?;
        let mut cursor = CursorStore::open(&store.config().dir)?;
        assert_eq!(cursor.current().last_history_bucket_ts, 0);
        let serve = async {
            let (stream, req) = receive(&listener).await?;
            check_point(&req, id, cpu, ts)?;
            if !lost {
                let duplicate = usize::from(id == "demo-a");
                reply(
                    stream,
                    200,
                    &ack(1 - duplicate, duplicate, ts.timestamp_millis()),
                )
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (out, result) = tokio::join!(sender.tick(&cfg, &store, &mut cursor, now), serve);
        result?;
        if lost {
            assert!(matches!(out, BackfillStepOutcome::Backoff { .. }));
            assert_eq!(
                CursorStore::open(&store.config().dir)?
                    .current()
                    .last_history_bucket_ts,
                0
            );
            // 远端已处理，本地未收到回执。重启、轮换凭据后应按原归属幂等重放。
            sender = BackfillScheduler::new();
            cfg.secret.push_str("_rotated");
            cfg.ua.push_str("-updated");
        } else {
            assert!(matches!(out, BackfillStepOutcome::Uploaded { .. }));
            assert_eq!(
                CursorStore::open(&store.config().dir)?
                    .current()
                    .last_history_bucket_ts,
                ts.timestamp_millis()
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn late_ack_is_confined_to_original_node_and_panel() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let ts = now - TimeDelta::minutes(10);
    let (first, a) = panel().await?;
    let (second, b) = panel().await?;
    // 不同面板可分配相同 ID。先挂起 A 的网络响应，再切 B。
    assert_eq!(a.server_id, b.server_id);
    let mut a_store = offline(root.path(), &a)?;
    let mut b_store = offline(root.path(), &b)?;
    a_store.write_batch_at([marked(ts, 31.0)], now)?;
    b_store.write_batch_at([marked(ts, 73.0)], now)?;
    let a_dir = a_store.config().dir.clone();
    let b_dir = b_store.config().dir.clone();
    assert_ne!(a_dir, b_dir);
    let mut old_cursor = CursorStore::open(&a_dir)?;
    let mut b_cursor = CursorStore::open(&b_dir)?;
    let mut scheduler = BackfillScheduler::new();
    for (store, cursor) in [(&a_store, &mut b_cursor), (&b_store, &mut old_cursor)] {
        let out = BackfillScheduler::new().tick(&b, store, cursor, now).await;
        assert!(matches!(out, BackfillStepOutcome::Backoff { .. }));
    }
    let exercise = async {
        let (stream_a, req_a) = receive(&first).await?;
        check_point(&req_a, &a.server_id, 31.0, ts)?;
        let mut next = BackfillScheduler::new();
        let serve_b = async {
            let (stream_b, req_b) = receive(&second).await?;
            check_point(&req_b, &b.server_id, 73.0, ts)?;
            // B 尚未确认，A 的迟到成功不得推进 B。
            reply(stream_a, 200, &ack(1, 0, ts.timestamp_millis())).await?;
            tokio::time::timeout(Duration::from_secs(3), async {
                while !a_dir.join("cursor.json").exists() {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            assert_eq!(
                CursorStore::open(&b_dir)?.current().last_history_bucket_ts,
                0
            );
            reply(stream_b, 503, "").await?;
            Ok::<_, anyhow::Error>(())
        };
        let (out, done) = tokio::join!(next.tick(&b, &b_store, &mut b_cursor, now), serve_b);
        done?;
        assert!(matches!(out, BackfillStepOutcome::Backoff { .. }));
        Ok::<_, anyhow::Error>(())
    };
    let (out, done) = tokio::join!(scheduler.tick(&a, &a_store, &mut old_cursor, now), exercise);
    done?;
    assert!(matches!(out, BackfillStepOutcome::Uploaded { .. }));
    assert_eq!(
        CursorStore::open(&a_dir)?.current().last_history_bucket_ts,
        ts.timestamp_millis()
    );
    assert_eq!(
        CursorStore::open(&b_dir)?.current().last_history_bucket_ts,
        0
    );
    Ok(())
}

#[tokio::test]
async fn unknown_legacy_owner_is_never_sent_or_adopted() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let (listener, mut cfg) = panel().await?;
    let ts = now - TimeDelta::minutes(10);
    let mut old = SpoolStore::open(SpoolConfig::with_defaults(root.path()))?;
    old.write_batch_at([marked(ts, 88.0)], now)?;
    let saved = old.list_shards()?.remove(0);
    let data = fs::read(&saved.path)?;
    let mut cursor = CursorStore::open(root.path())?;
    cursor.advance_daily_rollup(1)?;
    let progress = fs::read(root.path().join("cursor.json"))?;
    for id in ["demo-a", "demo-b", "demo-a"] {
        cfg.server_id = id.into();
        let outcome = BackfillScheduler::new()
            .tick(&cfg, &old, &mut cursor, now)
            .await;
        assert!(matches!(outcome, BackfillStepOutcome::Backoff { .. }));
        let fresh = offline(root.path(), &cfg)?;
        let mut current = CursorStore::open(&fresh.config().dir)?;
        assert_eq!(current.current().last_daily_rollup_ts, 0);
        assert_eq!(
            BackfillScheduler::new()
                .tick(&cfg, &fresh, &mut current, now)
                .await,
            BackfillStepOutcome::Idle
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(fs::read(&saved.path)?, data);
    assert_eq!(fs::read(root.path().join("cursor.json"))?, progress);
    assert_eq!(old.read_shard_resilient(&saved)?, [marked(ts, 88.0)]);
    Ok(())
}

#[tokio::test]
async fn ownership_conflict_keeps_the_whole_batch_for_recovery() -> anyhow::Result<()> {
    let root = tempdir()?;
    let (listener, mut cfg) = panel().await?;
    let now = instant();
    let high = (now - TimeDelta::minutes(10)).timestamp_millis();
    let store = |cfg: &AgentConfig| offline(root.path(), cfg);
    let points = [
        marked(now - TimeDelta::minutes(20), 11.0),
        marked(now - TimeDelta::minutes(10), 22.0),
    ];
    store(&cfg)?.write_batch_at(points.clone(), now)?;
    let mut scheduler = BackfillScheduler::new();
    for (code, body, delay) in [
        (409, ack(2, 0, high), 21_600),
        (401, ack(1, 1, high), 21_600),
        (409, ack(1, 0, high), 21_600),
        (200, ack(0, 1, high), 60),
        (200, ack(1, 1, high), 0),
    ] {
        let reopened = store(&cfg)?;
        let mut cursor = CursorStore::open(&reopened.config().dir)?;
        assert_eq!(cursor.current().last_history_bucket_ts, 0);
        assert_eq!(
            reopened.read_shard_resilient(&reopened.list_shards()?[0])?,
            points
        );
        let serve = async {
            let (stream, req) = receive(&listener).await?;
            assert_eq!(req.server_id, cfg.server_id);
            assert_eq!(req.points.len(), points.len());
            for (point, sent) in points.iter().zip(req.points) {
                assert_eq!(sent.bucket_ts(), point.timestamp);
                assert_eq!(serde_json::to_value(&sent)?["cpu_avg"], point.cpu);
            }
            reply(stream, code, &body).await?;
            Ok::<_, anyhow::Error>(())
        };
        let (out, done) = tokio::join!(scheduler.tick(&cfg, &reopened, &mut cursor, now), serve);
        done?;
        if delay == 0 {
            assert!(matches!(
                out,
                BackfillStepOutcome::Uploaded {
                    accepted: 1,
                    deduplicated: 1,
                    ..
                }
            ));
            assert_eq!(
                CursorStore::open(&reopened.config().dir)?
                    .current()
                    .last_history_bucket_ts,
                high
            );
            break;
        }
        assert_eq!(
            out,
            BackfillStepOutcome::Backoff {
                retry_after_secs: delay
            }
        );
        assert_eq!(
            scheduler.tick(&cfg, &reopened, &mut cursor, now).await,
            BackfillStepOutcome::Deferred
        );
        assert!(!reopened.config().dir.join("cursor.json").exists());
        if code == 401 {
            cfg.secret.push_str("_rotated");
        } else {
            scheduler = BackfillScheduler::new();
        }
    }
    Ok(())
}

#[test]
fn quota_error_retains_at_most_600_samples_without_evicting_another_owner() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let cfg = |id: &str| AgentConfig {
        worker_url: "https://example.com/update".into(),
        server_id: id.into(),
        ..Default::default()
    };
    let mut old = SpoolStore::open(SpoolConfig::with_defaults(root.path()))?;
    old.write_batch_at(
        (0..1500).map(|i| marked(now - TimeDelta::seconds(i), 1.0)),
        now,
    )?;
    let mut a = offline(root.path(), &cfg("demo-a"))?;
    a.write_batch_at([marked(now, 2.0)], now)?;
    let total = old.total_bytes()? + a.total_bytes()?;
    let mut cap = SpoolConfig::with_defaults(root.path());
    cap.max_bytes = total + 1;
    let mut b = Destination::from_config(&cfg("demo-b"))
        .unwrap()
        .open_spool(cap)?;
    assert!(b
        .write_batch_at((0..601).map(|_| marked(now, 3.0)), now)
        .is_err());
    assert_eq!(b.pending_len(), 600);
    assert_eq!(b.total_bytes()?, 0);
    assert_eq!(old.total_bytes()? + a.total_bytes()?, total);
    assert!(b.flush_at(now).is_err());
    assert_eq!(b.pending_len(), 600);
    // 操作员移出已核对并备份的存量，模拟空间恢复。
    let archive = tempdir()?;
    for source in [old, a] {
        let shard = source.list_shards()?.remove(0);
        fs::rename(
            &shard.path,
            archive.path().join(source.partition().unwrap_or("legacy")),
        )?;
    }
    b.flush_at(now)?;
    assert_eq!(b.pending_len(), 0);
    assert_eq!(b.read_shard_resilient(&b.list_shards()?[0])?.len(), 600);
    assert!(b.total_bytes()? <= total + 1);
    Ok(())
}

fn truncate_tail(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    let mut bytes = fs::read(path)?;
    bytes.truncate(bytes.len() - 5);
    fs::write(path, &bytes)?;
    Ok(bytes)
}

// 每一轮由独立进程重新打开归属目录、分片和游标。
#[tokio::test]
async fn truncated_members_replay_all_valid_points_across_processes() -> anyhow::Result<()> {
    use std::process::Command;
    let now = instant() + TimeDelta::hours(8);
    let beginning = now - TimeDelta::minutes(400);
    if let Some(root) = std::env::var_os("CFSMX_TEST_REPLAY_DIR") {
        cfsmx_agent::init_tls_provider();
        let cfg = AgentConfig {
            worker_url: std::env::var("CFSMX_TEST_REPLAY_URL")?,
            server_id: "demo-a".into(),
            secret: "demo_token_placeholder".into(),
            ..Default::default()
        };
        let spool = offline(std::path::Path::new(&root), &cfg)?;
        let mut cursor = CursorStore::open(&spool.config().dir)?;
        let out = BackfillScheduler::new()
            .tick(&cfg, &spool, &mut cursor, now)
            .await;
        assert!(
            matches!(
                out,
                BackfillStepOutcome::Uploaded { .. } | BackfillStepOutcome::Backoff { .. }
            ),
            "{out:?}"
        );
        return Ok(());
    }
    let root = tempdir()?;
    let (listener, mut cfg) = panel().await?;
    cfg.server_id = "demo-a".into();
    let mut store = offline(root.path(), &cfg)?;
    for i in 0..40 {
        store.write_batch_at(
            [marked(
                beginning + TimeDelta::minutes(i64::from(i) * 10),
                f64::from(i),
            )],
            now,
        )?;
    }
    let path = store.list_shards()?.remove(0).path;
    let damaged = truncate_tail(&path)?;
    let cursor = || -> anyhow::Result<i64> {
        Ok(CursorStore::open(&store.config().dir)?
            .current()
            .last_history_bucket_ts)
    };
    for (start, count, code) in [(0, 24, 503), (0, 24, 200), (24, 16, 200)] {
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "truncated_members_replay_all_valid_points_across_processes",
            ])
            .env("CFSMX_TEST_REPLAY_DIR", root.path())
            .env("CFSMX_TEST_REPLAY_URL", &cfg.worker_url)
            .spawn()?;
        let (stream, req) = receive(&listener).await?;
        assert_eq!(req.server_id, cfg.server_id);
        assert_eq!(req.points.len(), count);
        for (index, sent) in req.points.iter().enumerate() {
            let marker = u32::try_from(start + index)?;
            assert_eq!(
                sent.bucket_ts(),
                (beginning + TimeDelta::minutes(i64::from(marker) * 10)).timestamp_millis()
            );
            assert_eq!(serde_json::to_value(sent)?["cpu_avg"], f64::from(marker));
        }
        let high = req.points[count - 1].bucket_ts();
        reply(stream, code, &ack(count, 0, high)).await?;
        assert!(child.wait()?.success());
        assert_eq!(cursor()?, if code == 200 { high } else { 0 });
        assert!(path.exists(), "已解码样本须在响应前持久化");
    }
    let backup =
        fs::read_dir(store.config().dir.join("corrupt"))?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(backup.len(), 1);
    assert_eq!(fs::read(backup[0].path())?, damaged);
    let mut scheduler = BackfillScheduler::new();
    let mut last = CursorStore::open(&store.config().dir)?;
    for _ in 0..3 {
        assert_eq!(
            scheduler.tick(&cfg, &store, &mut last, now).await,
            BackfillStepOutcome::Idle
        );
    }
    assert_eq!(scheduler.shard_reads(), 1);
    cfg.server_id = "demo-b".into();
    let other = offline(root.path(), &cfg)?;
    assert_eq!(other.list_shards()?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn failed_repair_never_removes_the_source_or_confirms_a_bucket() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let (listener, cfg) = panel().await?;
    let mut writer = offline(root.path(), &cfg)?;
    let at = now - TimeDelta::minutes(10);
    writer.write_batch_at([marked(at, 51.0)], now)?;
    let path = writer.list_shards()?.remove(0).path;
    let damaged = truncate_tail(&path)?;
    let corrupt = writer.config().dir.join("corrupt");
    fs::write(&corrupt, b"occupied")?;
    let mut cursor = CursorStore::open(&writer.config().dir)?;
    let mut tiny = SpoolConfig::with_defaults(root.path());
    tiny.max_bytes = 1;
    let limited = Destination::from_config(&cfg).unwrap().open_spool(tiny)?;
    for spool in [&writer, &limited] {
        assert!(matches!(
            BackfillScheduler::new()
                .tick(&cfg, spool, &mut cursor, now)
                .await,
            BackfillStepOutcome::Backoff { .. }
        ));
        assert_eq!(cursor.current().last_history_bucket_ts, 0);
        assert_eq!(fs::read(&path)?, damaged);
        if corrupt.is_file() {
            fs::remove_file(&corrupt)?;
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
    let mut scheduler = BackfillScheduler::new();
    let serve = async {
        let (stream, req) = receive(&listener).await?;
        check_point(&req, &cfg.server_id, 51.0, at)?;
        reply(stream, 200, &ack(1, 0, at.timestamp_millis())).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (out, done) = tokio::join!(scheduler.tick(&cfg, &writer, &mut cursor, now), serve);
    done?;
    assert!(matches!(out, BackfillStepOutcome::Uploaded { .. }));
    assert_eq!(
        writer.read_shard_resilient(&writer.list_shards()?[0])?,
        [marked(at, 51.0)]
    );
    Ok(())
}

#[test]
fn expired_and_immediately_evicted_samples_are_not_reported_as_durable() -> anyhow::Result<()> {
    use cfsmx_spool::WriteOutcome;
    let root = tempdir()?;
    let now = instant();
    let mut config = SpoolConfig::with_defaults(root.path());
    let mut store = SpoolStore::open(config.clone())?;
    let stale = sample(now - TimeDelta::days(366));
    let mixed = store.write_batch_at([stale, sample(now)], now)?;
    assert_eq!(
        mixed,
        WriteOutcome::Evicted {
            retained: 1,
            dropped: 1
        }
    );
    assert_eq!(
        store.read_shard_resilient(&store.list_shards()?[0])?,
        [sample(now)]
    );
    config.max_bytes = 1;
    let mut tiny = SpoolStore::open(config)?;
    assert_eq!(
        tiny.write_batch_at([sample(now)], now)?,
        WriteOutcome::Evicted {
            retained: 0,
            dropped: 1
        }
    );
    assert!(tiny.total_bytes()? <= 1);
    Ok(())
}

#[test]
fn delayed_ledger_uses_each_applied_reset_day_and_timezone() -> anyhow::Result<()> {
    use cfsmx_agent::config_store::apply_dynamic_patch;
    use cfsmx_protocol::{
        compute_config_md5, parse_remote_config_form, serialize_agent_config, ConnectionMode,
    };
    use chrono::FixedOffset;

    let midnight = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let at = |seconds, zone: i32| {
        (midnight + TimeDelta::seconds(seconds))
            .with_timezone(&FixedOffset::east_opt(zone * 3600).unwrap())
    };
    let meter = |rx| NetBytes {
        rx,
        tx: rx * 2,
        fingerprint: "demo".into(),
    };
    // 已落盘、首样本、次样本各自的重置日和时区，后两次相对 UTC 月界的秒数。
    for (case, [seed, first, second], [z0, z1, z2], [t1, t2], expected) in [
        ("A", [1, 1, 15], [0; 3], [0, 60], 50),
        ("B", [15, 15, 1], [0; 3], [0, 60], 150),
        ("C", [1, 31, 31], [14, 14, -12], [0, 27 * 3600], 150),
        ("D", [1; 3], [14, 14, -12], [0, 27 * 3600], 150),
        ("E", [1; 3], [0; 3], [0, 60], 50),
        ("F", [15; 3], [0; 3], [0, 60], 150),
        ("G", [15, 15, 1], [0; 3], [1, 61], 150),
        ("H", [1, 1, 15], [0; 3], [1, 61], 50),
        ("I", [15, 15, 1], [0; 3], [-1, 1], 40),
        ("J", [1; 3], [0; 3], [-1, 1], 40),
        ("K", [1; 3], [14, -12, -12], [0, 27 * 3600], 150),
        ("L", [1, 1, 15], [0; 3], [60, 120], 50),
        ("M", [15, 15, 1], [0; 3], [60, 120], 150),
    ] {
        let dir = tempdir()?;
        let path = dir.path().join("traffic.json");
        let control = dir.path().join("control.json");
        let mut normal = TrafficLedger::open(&control)?;
        normal.update_at(&meter(1000), seed, "demo", &at(-180, z0));
        normal.update_at(&meter(1100), seed, "demo", &at(-120, z0));
        normal.flush()?;
        let mirror = path.with_extension("json.bak");
        fs::copy(&control, &mirror)?;
        // 用目录模拟主账读失败，即使以管理员身份运行也会触发。
        fs::create_dir(&path)?;
        let mut delayed = TrafficLedger::open_for_collection(&path);
        let mut cfg = AgentConfig::default();
        for (day, time, count, provisional) in [
            (first, at(t1, z1), 1110, (0, 0)),
            (second, at(t2, z2), 1150, (40, 80)),
        ] {
            let panel = AgentConfig {
                reset_day: day,
                interface: "demo".into(),
                report_interval: 60,
                connection_mode: ConnectionMode::Http,
                ..AgentConfig::default()
            };
            let body = serialize_agent_config(&panel);
            let patch = parse_remote_config_form(&body, Some(&compute_config_md5(&panel)))?;
            apply_dynamic_patch(&mut cfg, &patch);
            assert_eq!(cfg.reset_day, day);
            assert_eq!(cfg.interface, "demo");
            normal.update_at(&meter(count), cfg.reset_day, &cfg.interface, &time);
            assert_eq!(
                delayed.update_at(&meter(count), cfg.reset_day, &cfg.interface, &time),
                provisional,
                "{case} 故障期暂计"
            );
            assert!(delayed.flush().is_err());
            assert_eq!(fs::read(&mirror)?, fs::read(&control)?);
        }
        fs::remove_dir(&path)?;
        fs::copy(&mirror, &path)?;
        delayed.flush()?;
        delayed.flush()?;
        normal.flush()?;
        assert_eq!(normal.state().rx_period, expected, "{case} 对照");
        assert_eq!(delayed.state(), normal.state(), "{case} 恢复");
        assert_eq!(fs::read(&path)?, fs::read(&control)?, "{case} 主账");
        assert_eq!(fs::read(&path)?, fs::read(&mirror)?, "{case} 镜像");
        let mut restarted = TrafficLedger::open(&path)?;
        for ledger in [&mut normal, &mut delayed, &mut restarted] {
            assert_eq!(
                ledger.update_at(
                    &meter(1160),
                    cfg.reset_day,
                    &cfg.interface,
                    &at(t2 + 60, z2)
                ),
                (expected + 10, (expected + 10) * 2),
                "{case} 下一次上报"
            );
        }
    }
    Ok(())
}

#[test]
fn volatile_retry_bound_and_counter_reset_are_explicit() -> anyhow::Result<()> {
    let root = tempdir()?;
    let now = instant();
    let log = root.path().join("warnings");
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(fs::File::create(&log)?)
        .finish();
    let _scope = tracing::subscriber::set_default(subscriber);
    let dir = root.path().join("spool");
    let mut store = SpoolStore::open(SpoolConfig::with_defaults(&dir))?;
    let blocked = dir.join(format!("{}.jsonl.gz", now.date_naive()));
    fs::create_dir(&blocked)?;
    let batch = (0..607).map(|n| sample(now + TimeDelta::seconds(n)));
    assert!(store.write_batch_at(batch, now).is_err());
    assert_eq!(store.pending_len(), 600);
    assert_eq!(
        SpoolStore::open(SpoolConfig::with_defaults(&dir))?.pending_len(),
        0
    );
    fs::remove_dir(&blocked)?;
    store.flush_at(now)?;
    let samples = store.read_shard_resilient(&store.list_shards()?[0])?;
    assert_eq!(samples.len(), 600);
    assert_eq!(samples[0].timestamp, now.timestamp_millis());
    assert_eq!(
        samples[599].timestamp,
        (now + TimeDelta::seconds(599)).timestamp_millis()
    );

    let path = root.path().join("traffic.json");
    let raw = |rx| NetBytes {
        rx,
        tx: rx * 2,
        fingerprint: "demo".into(),
    };
    let mut ledger = TrafficLedger::open(&path)?;
    ledger.update_at(&raw(10), 1, "", &now);
    ledger.update_at(&raw(110), 1, "", &now);
    ledger.flush()?;
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    for n in 111..=171 {
        ledger.update_at(&raw(n), 1, "", &now);
        assert!(ledger.flush().is_err());
    }
    assert_eq!(ledger.state().rx_period, 161);
    drop(ledger);
    fs::remove_dir(&path)?;
    // 恢复镜像后，原始计数连续可以补差。若同时重置，仅能恢复上次落盘累计。
    let mut continuous = TrafficLedger::open(&path)?;
    assert_eq!(continuous.update_at(&raw(172), 1, "", &now), (162, 324));
    let mut restarted = TrafficLedger::open(&path)?;
    assert_eq!(restarted.update_at(&raw(2), 1, "", &now), (100, 200));
    assert_eq!(restarted.update_at(&raw(5), 1, "", &now), (103, 206));
    restarted.flush()?;
    let warnings = fs::read_to_string(log)?;
    assert!(
        warnings.contains("重试缓冲已满") && warnings.contains("dropped=7"),
        "{warnings}"
    );
    assert!(warnings.contains("网卡计数器回绕或重置"), "{warnings}");
    Ok(())
}

#[tokio::test]
async fn legacy_export_keeps_damaged_original_unassigned() -> anyhow::Result<()> {
    use cfsmx_spool::{export_samples, ExportFormat, ExportOptions};
    let root = tempdir()?;
    let now = instant();
    let (listener, cfg) = panel().await?;
    let mut old = SpoolStore::open(SpoolConfig::with_defaults(root.path()))?;
    old.write_batch_at([marked(now - TimeDelta::minutes(10), 43.0)], now)?;
    let path = old.list_shards()?.remove(0).path;
    let original = truncate_tail(&path)?;
    let options = ExportOptions {
        from: None,
        to: None,
        format: ExportFormat::Jsonl,
    };
    for _ in 0..2 {
        let mut out = Vec::new();
        let report = export_samples(&old, &options, &mut out)?;
        assert_eq!(report.samples_exported, 1);
        assert_eq!(
            serde_json::from_slice::<MetricSample>(&out)?,
            marked(now - TimeDelta::minutes(10), 43.0)
        );
        assert_eq!(fs::read(&path)?, original);
    }
    let mut cursor = CursorStore::open(root.path())?;
    assert!(matches!(
        BackfillScheduler::new()
            .tick(&cfg, &old, &mut cursor, now)
            .await,
        BackfillStepOutcome::Backoff { .. }
    ));
    let fresh = offline(root.path(), &cfg)?;
    let mut current = CursorStore::open(&fresh.config().dir)?;
    assert_eq!(
        BackfillScheduler::new()
            .tick(&cfg, &fresh, &mut current, now)
            .await,
        BackfillStepOutcome::Idle
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(fs::read(&path)?, original);
    Ok(())
}

#[tokio::test]
async fn clock_rollback_retries_only_unconfirmed_closed_buckets() -> anyhow::Result<()> {
    let root = tempdir()?;
    let (listener, cfg) = panel().await?;
    let high = instant();
    let old = high - TimeDelta::hours(26);
    let same_day = high - TimeDelta::minutes(10);
    let later = high + TimeDelta::minutes(10);
    let close = later + TimeDelta::minutes(10);
    let mut spool = offline(root.path(), &cfg)?;
    let path = spool.config().dir.join("cursor.json");
    let mut cursor = CursorStore::open(&spool.config().dir)?;
    let mut sender = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 2);
    spool.write_batch_at([marked(high, 11.0)], high)?;
    let serve = async {
        let (stream, req) = receive(&listener).await?;
        check_point(&req, &cfg.server_id, 11.0, high)?;
        reply(stream, 200, &ack(1, 0, high.timestamp_millis())).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (out, result) = tokio::join!(sender.tick(&cfg, &spool, &mut cursor, later), serve);
    result?;
    assert!(matches!(
        out,
        BackfillStepOutcome::Uploaded { accepted: 1, .. }
    ));
    let saved = fs::read(&path)?;
    spool.write_batch_at([marked(old, 77.0)], old)?;
    assert_eq!(
        sender.tick(&cfg, &spool, &mut cursor, old).await,
        BackfillStepOutcome::Idle
    );
    spool.write_batch_at([marked(same_day, 55.0)], same_day)?;
    spool.write_batch_at([marked(later, 33.0)], later)?;
    // 两个旧桶都在水位之下。部分回执、连接丢失、落盘失败均须整批重试。
    for attempt in 0..4 {
        let mut restarted = CursorStore::open(&spool.config().dir)?;
        let mut retry = BackfillScheduler::with_cadence(Duration::ZERO, 0, 600, 2);
        let serve = async {
            let (stream, req) = receive(&listener).await?;
            assert_eq!(req.points.len(), 2);
            assert_eq!(req.points[0].bucket_ts(), old.timestamp_millis());
            assert_eq!(req.points[1].bucket_ts(), same_day.timestamp_millis());
            if attempt == 2 {
                fs::rename(&path, path.with_extension("saved"))?;
                fs::create_dir(&path)?;
            }
            if attempt != 1 {
                let count = if attempt == 0 { 1 } else { 2 };
                reply(stream, 200, &ack(0, count, same_day.timestamp_millis())).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (out, result) = tokio::join!(retry.tick(&cfg, &spool, &mut restarted, close), serve);
        result?;
        if attempt == 2 {
            fs::remove_dir(&path)?;
            fs::rename(path.with_extension("saved"), &path)?;
        }
        if attempt < 3 {
            assert!(matches!(out, BackfillStepOutcome::Backoff { .. }));
            assert_eq!(fs::read(&path)?, saved);
            assert_eq!(restarted.current(), cursor.current());
        } else {
            assert!(matches!(
                out,
                BackfillStepOutcome::Uploaded {
                    accepted: 0,
                    deduplicated: 2,
                    ..
                }
            ));
            assert_ne!(fs::read(&path)?, saved);
        }
        assert_eq!(
            restarted.current().last_history_bucket_ts,
            high.timestamp_millis()
        );
    }
    let mut cursor = CursorStore::open(&spool.config().dir)?;
    let serve = async {
        let (stream, req) = receive(&listener).await?;
        check_point(&req, &cfg.server_id, 33.0, later)?;
        reply(stream, 200, &ack(1, 0, later.timestamp_millis())).await?;
        Ok::<_, anyhow::Error>(())
    };
    let (out, result) = tokio::join!(sender.tick(&cfg, &spool, &mut cursor, close), serve);
    result?;
    assert!(matches!(
        out,
        BackfillStepOutcome::Uploaded { accepted: 1, .. }
    ));
    let mut cursor = CursorStore::open(&spool.config().dir)?;
    let reads = sender.shard_reads();
    for _ in 0..12 {
        assert_eq!(
            sender.tick(&cfg, &spool, &mut cursor, close).await,
            BackfillStepOutcome::Idle
        );
    }
    assert_eq!(sender.shard_reads(), reads);
    Ok(())
}

#[tokio::test]
async fn legacy_daily_watermark_does_not_confirm_missing_utc_days() -> anyhow::Result<()> {
    let root = tempdir()?;
    let (listener, cfg) = panel().await?;
    let now = instant();
    let high = now - TimeDelta::days(9) - TimeDelta::hours(3);
    let earlier = high - TimeDelta::days(1);
    let later = high + TimeDelta::days(1);
    let mut spool = offline(root.path(), &cfg)?;
    spool.write_batch_at([marked(high, 11.0)], high)?;
    let path = spool.config().dir.join("cursor.json");
    let legacy = serde_json::json!({"last_daily_rollup_ts":high.timestamp_millis(),"last_history_bucket_ts":0});
    fs::write(&path, serde_json::to_vec(&legacy)?)?;
    spool.write_batch_at([marked(earlier, 77.0)], earlier)?;
    spool.write_batch_at([marked(later, 33.0)], later)?;
    let mut cursor = CursorStore::open(&spool.config().dir)?;
    let serve = async {
        let (stream, req) = receive(&listener).await?;
        assert_eq!(req.tier, BackfillTier::DailyRollup);
        assert_eq!(req.points.len(), 2);
        assert_eq!(req.points[0].bucket_ts(), earlier.timestamp_millis());
        assert_eq!(req.points[1].bucket_ts(), later.timestamp_millis());
        reply(stream, 200, &ack(2, 0, later.timestamp_millis())).await?;
        Ok::<_, anyhow::Error>(())
    };
    let mut sender = BackfillScheduler::new();
    let (out, result) = tokio::join!(sender.tick(&cfg, &spool, &mut cursor, now), serve);
    result?;
    assert!(matches!(
        out,
        BackfillStepOutcome::Uploaded { accepted: 2, .. }
    ));
    let mut fresh = BackfillScheduler::new();
    let mut disk = CursorStore::open(&spool.config().dir)?;
    assert_eq!(
        disk.current().last_daily_rollup_ts,
        later.timestamp_millis()
    );
    assert_eq!(disk.current().last_history_bucket_ts, 0);
    assert_eq!(
        fresh.tick(&cfg, &spool, &mut disk, now).await,
        BackfillStepOutcome::Idle
    );
    assert_eq!(fresh.shard_reads(), 0);
    Ok(())
}
