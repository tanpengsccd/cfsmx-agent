# cfsmx-agent Architecture

`cfsmx-agent` 的 Cargo 工作区包含 5 个 crate，覆盖 Linux musl 的 amd64、arm64、armv7，以及 macOS 和 Windows 的 amd64、arm64。

## Workspace Layout

| Crate | Responsibility |
| :--- | :--- |
| `crates/cfsmx-storage` | 私有文件权限、原子替换、损坏文件隔离。 |
| `crates/cfsmx-protocol` | Schema v7 strongly typed models (`AgentConfig`, `MetricSample`, `UpdatePayload`, `WssServerFrame`), CFSMX-exact `compute_config_md5`, form-urlencoded dynamic config parser, and tiered `BackfillRequest`/`BackfillResponse` contracts. |
| `crates/cfsmx-collect` | Cross-platform system metrics (`sysinfo`), Linux `/proc/diskstats` I/O delta tracker, `/proc/net/*` & `netstat` socket counters, atomic monthly `TrafficLedger` (compatible with legacy `traffic.dat`), 2s-timeout `nvidia-smi` GPU probe, TCP/ICMP rolling-median latency & packet-loss prober (with `-ping_source`), and cached public IPv4/IPv6 discovery. |
| `crates/cfsmx-spool` | Crash-safe UTC daily-shard gzipped JSONL spool (`YYYY-MM-DD.jsonl.gz` via pure-Rust `flate2`/`miniz_oxide`), three hard disk guardrails, corruption quarantine (`corrupt/`), atomic `cursor.json`, tiered downsampling (`history` 5–15m & `daily_rollup` 1d), and streaming `jsonl`/`csv` export. |
| `crates/cfsmx-agent` | CLI (supporting both `--flag` and legacy Go `-flag=value`), HTTP + WSS reporting daemon, low-priority backfill scheduler, safe legacy `cf-probe` migration, read-only `doctor`, 6-step atomic self-updater with mirror failover, and 3-OS service lifecycle (`systemd`, Alpine `OpenRC`, macOS `launchd`, Windows SCM). |

## 实例数据与故障恢复

- `--spool-dir` 优先于本地配置 `SPOOL_DIR`。命令行相对路径按当前目录解析，安装服务时保存绝对路径。配置中的相对路径按配置目录解析，不参与远程配置和 Schema v7 摘要。
- 系统实例默认使用 Linux 的 `/var/lib/<service>/spool` 或 macOS 的 `/usr/local/var/lib/<service>/spool`。显式传入默认配置文件时路径不变。Windows、用户实例和自定义配置默认使用配置旁的 `spool`。
- 旧服务在默认配置旁已有分片或游标时沿用旧目录。两处都有数据时记录告警，使用 `export --spool-dir` 分别核对。不会自动移动数据或合并游标。
- `cfsmx-storage` 在 Unix 上以 0600 创建私有文件和临时文件，启动或正式迁移时只修复实例文件。使用同目录临时文件同步后原子替换，拒绝文件链接与 Unix 多硬链接。
- 主账本和镜像分别原子保存。写入失败保留内存增量，每 10 秒重试，告警间隔至少一分钟。启动时主账暂不可读则标记月账未知，其他指标继续上报。损坏的主账本会隔离至 `corrupt` 并尝试恢复镜像，双份损坏时需人工核对并校正。
- 分片写入失败只重试未落盘日期，默认最多保留 600 条待重试样本。持续故障超出缓冲的样本会被丢弃并告警。异常断电可能丢失尚未落盘的内存数据。

### Docker 入口和凭据归属

仅 Linux Docker 中使用镜像默认配置路径运行时，按下表选择身份。其他路径和非容器实例仍按原文件和 CLI 规则启动。

| 启动条件 | 身份来源和写入范围 |
| --- | --- |
| 无配置文件，按面板命令启动 | 必须同时传入 SERVER_ID、SECRET、WORKER_URL，可选 UA。上报地址使用不含凭据、查询和片段的 HTTP(S) 地址。仅在内存更新配置，重启重新读取环境。 |
| 挂载已有配置 | 文件优先，忽略所有环境连接参数。文件不可读或缺少必要凭据时先修复文件，不能用环境补齐。 |
| 显式 CLI | 沿用显式覆盖。空卷不能混用 CLI 和环境身份。更换已有节点、上报地址或补传地址需同时指定 --id、--url 和 --secret，切换时不继承旧配置和补传地址，不回写原配置。 |

数据卷须允许运行用户读写，已有私有文件应归属运行用户，权限 0600。只读或属主错误时，停容器备份后修复挂载或属主。切换节点建议新建卷。复用无配置文件的卷时，仍按上报地址、补传地址和节点 ID 隔离分片、游标和月账。轮换密钥时保持三者一致，重新创建容器传入新凭据。环境变量对能检查容器的管理员可见，请勿共享包含环境的完整检查输出。

### 升级旧目录与月账

- 同一离线根目录按上报地址、实际补传地址、节点 ID 的摘要划分子目录。每个目录独立保存分片和游标。月账按同一摘要保存在配置旁。轮换 SECRET、UA 或采样参数不会改变归属。切回原地址与节点即可续传。多个分区和旧根目录的活动分片共享 500 MiB 上限，只淘汰当前分区。空间不足时请先备份并移出已核对的旧分片。
- 未注册的样本使用本次运行专属的 pending 目录。只有本进程收到有效注册响应且目标不存在时才整体转入。目标已存在或注册前异常退出，请按旧目录流程核对留存的分片和月账。
- beta.2 和早期 beta 的平铺分片、游标和月账没有可靠归属，升级时保留原件并告警。先停服并备份，使用 `export --spool-dir <旧根目录>` 核对历史，用 `status --config <配置文件>` 查看目标 Spool 和 Traffic。若服务指定了离线根目录，查询时也应附上同一 `--spool-dir`。
- 仅在确认数据全部属于该节点且目标为空时，把旧分片复制到目标子目录，把已核对的月账复制到目标 Traffic 文件。目录设为 0700，私有文件设为 0600。保留旧游标原件，目标从零按桶幂等重放。已有目标数据、归属混杂或不明时勿覆盖或直接合并，先核对面板记录，按节点恢复并校正月流量。
- 月账按当地实际计费起始日期和重置日识别。短月缺少计费日时顺延到下月 1 日。时区回拨时保留已进入的账期，避免重复清零。无法还原旧账期时保留累计值和 `unresolved` 快照并告警，需人工核对后校正。磁盘永久不可写时，进程退出无法恢复未持久化的内存增量。网卡计数器回绕或重置期间无法观测的字节也需核对。
- 启动时旧账暂不可读，暂计增量仅留在内存。本次采样先记账，重试时按各次采样生效的重置日和当地账期合并，再取上报值。读回前只发 `net_monthly_unavailable: true`，读回后使用合并累计并同步主账和镜像。既有样本不追溯改写。
- ⚠️ 先升级支持月账未知的面板，再升级探针。旧面板可能把缺失值当成真实清零并重复告警。旧探针读新分片时会跳过未知帧，连同该帧其他指标一起遗漏。回退前先停服，备份配置、主账、镜像及整个离线目录（含游标）。用新版执行 `cfsmx-agent export --config <配置文件> --spool-dir <离线根目录> --format jsonl --output <新文件>`，按节点和时间核对导出、未确认分片及面板已接收的桶。优先等待新版补传确认，保留备份，不改原始样本或游标。

## Offline Spool Guardrails

实时上报遇到网络故障、408、425、429、5xx 或无效响应时，样本进入离线队列。

1. **Max Age (`max_age_days = 365`)**: Oldest daily shards exceeding 365 days are evicted FIFO.
2. **Max Footprint (`max_bytes = 500 MiB`)**: Oldest daily shards are evicted FIFO until total spool size `<= 500 MiB`.
3. **Host Disk Protection (`min_free_disk_percent = 5.0%`)**: Before writing, free disk percentage on the spool filesystem is checked. If `< 5.0%`, existing shards are evicted FIFO; if free space STILL remains `< 5.0%`, new writes pause (`WriteOutcome::PausedLowDisk`) with a warning log so the agent never fills the host disk.

- 补传按原始 UTC 时间聚合，只发送已闭合的桶。当前 UTC 日期及之前 7 日按历史桶确认，更早日期按日汇总单独确认。回拨或晚写产生的缺口可以低于高水位。整批回执校验通过后，探针将本批确认键和两个单调高水位一起原子保存。升级时旧游标仅能证明每层最高键，其余有效键首次按批核对，已存在的记录计为去重。
- 面板不会用补传覆盖已有历史桶或同日汇总。已确认键内又有追加时，保留期内可用 `export` 核对原始样本。超出历史窗口后仅补尚未确认的日汇总。需要更正既有记录时，应先核对面板归档和本地导出，避免改时间或删除游标重传。
- 截断分片若仍能解码完整记录，探针先将损坏原件同步到本分区的 `corrupt` 目录，再原子重建活动分片，最后按正常批次补传。原件按内容去重，无法解码的记录不能恢复。导出只读取可用记录。隔离原件不计入活动分片配额，需另留空间并定期备份核对。
- 修复空间不足、隔离或替换失败时，保留原件并退避重试。删除失败会停止本次回收并报错。过期或写入后立即淘汰的批次返回 `WriteOutcome::Evicted`，分别报告留存与丢弃数。

## Six-Step Atomic Self-Update

1. **Mirror Resolution**: `explicit --mirror / UPDATE_PROXY` -> `direct GitHub Releases` -> `built-in public proxies` (`https://gh-proxy.org`, `https://hk.gh-proxy.org`), failing over automatically on `503`/`5xx`/timeouts.
2. **Magic Header Validation**: Verifies ELF (`\x7fELF`), Mach-O, or PE (`MZ`) header BEFORE touching disk, immediately rejecting proxy HTML error pages.
3. **SHA-256 Verification**: Matches against release `checksums.txt`.
4. **Same-Filesystem Staging & Backup**: Writes `<binary>.staging` + `fsync`, sets executable mode, backs up current active binary to `<binary>.prev`.
5. **Atomic Swap & Live Probe**: Atomically renames `<binary>.staging` -> `<binary>` and executes `<binary> version`.
6. **Automatic Rollback**: If the live probe fails, immediately restores `<binary>.prev` -> `<binary>` and removes staging remnants.
