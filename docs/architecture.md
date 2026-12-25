# cfsmx-agent Architecture

`cfsmx-agent` is structured as a 4-crate pure-Rust Cargo workspace with zero OpenSSL or system C library dependencies, enabling reliable cross-compilation across 7 targets (`linux/amd64`, `linux/arm64`, `linux/armv7` via `musl`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`).

## Workspace Layout

| Crate | Responsibility |
| :--- | :--- |
| `crates/cfsmx-protocol` | Schema v7 strongly typed models (`AgentConfig`, `MetricSample`, `UpdatePayload`, `WssServerFrame`), CFSMX-exact `compute_config_md5`, form-urlencoded dynamic config parser, and tiered `BackfillRequest`/`BackfillResponse` contracts. |
| `crates/cfsmx-collect` | Cross-platform system metrics (`sysinfo`), Linux `/proc/diskstats` I/O delta tracker, `/proc/net/*` & `netstat` socket counters, atomic monthly `TrafficLedger` (compatible with legacy `traffic.dat`), 2s-timeout `nvidia-smi` GPU probe, TCP/ICMP rolling-median latency & packet-loss prober (with `-ping_source`), and cached public IPv4/IPv6 discovery. |
| `crates/cfsmx-spool` | Crash-safe UTC daily-shard gzipped JSONL spool (`YYYY-MM-DD.jsonl.gz` via pure-Rust `flate2`/`miniz_oxide`), three hard disk guardrails, corruption quarantine (`corrupt/`), atomic `cursor.json`, tiered downsampling (`history` 5–15m & `daily_rollup` 1d), and streaming `jsonl`/`csv` export. |
| `crates/cfsmx-agent` | CLI (supporting both `--flag` and legacy Go `-flag=value`), HTTP + WSS reporting daemon, low-priority backfill scheduler, safe legacy `cf-probe` migration, read-only `doctor`, 6-step atomic self-updater with mirror failover, and 3-OS service lifecycle (`systemd`, Alpine `OpenRC`, macOS `launchd`, Windows SCM). |

## Offline Spool Guardrails

Whenever live reporting fails due to network outage, panel `429`/`503`, or `5xx`, samples are buffered into `cfsmx-spool`:

1. **Max Age (`max_age_days = 365`)**: Oldest daily shards exceeding 365 days are evicted FIFO.
2. **Max Footprint (`max_bytes = 500 MiB`)**: Oldest daily shards are evicted FIFO until total spool size `<= 500 MiB`.
3. **Host Disk Protection (`min_free_disk_percent = 5.0%`)**: Before writing, free disk percentage on the spool filesystem is checked. If `< 5.0%`, existing shards are evicted FIFO; if free space STILL remains `< 5.0%`, new writes pause (`WriteOutcome::PausedLowDisk`) with a warning log so the agent never fills the host disk.

Corrupted individual JSON lines are skipped on read; unreadable gzip shards are quarantined into `<spool_dir>/corrupt/` without crashing the daemon.

## Six-Step Atomic Self-Update

1. **Mirror Resolution**: `explicit --mirror / UPDATE_PROXY` -> `direct GitHub Releases` -> `built-in public proxies` (`https://gh-proxy.org`, `https://hk.gh-proxy.org`), failing over automatically on `503`/`5xx`/timeouts.
2. **Magic Header Validation**: Verifies ELF (`\x7fELF`), Mach-O, or PE (`MZ`) header BEFORE touching disk, immediately rejecting proxy HTML error pages.
3. **SHA-256 Verification**: Matches against release `checksums.txt`.
4. **Same-Filesystem Staging & Backup**: Writes `<binary>.staging` + `fsync`, sets executable mode, backs up current active binary to `<binary>.prev`.
5. **Atomic Swap & Live Probe**: Atomically renames `<binary>.staging` -> `<binary>` and executes `<binary> version`.
6. **Automatic Rollback**: If the live probe fails, immediately restores `<binary>.prev` -> `<binary>` and removes staging remnants.
