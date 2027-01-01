# CFSMX Protocol v8 & Tiered Backfill Contract

This document defines the exact wire compatibility between `cfsmx-agent` (Stage 1) and the CFSMX panel backend (including the Stage 2 backfill endpoint).

## 1. Real-Time Reporting (Schema v8)

### HTTP `POST /update` (and custom `/u/<path>`)

- **Request Headers**:
  - `Content-Type: application/json`
  - `User-Agent: <cfg.ua>` (default: `cfsm`, matching CFSMX WAF whitelist)
  - `X-Agent-Config-Schema: 8`
  - `X-Agent-Config-Md5: <32-hex-md5 or "none">`
  - `X-Agent-Version: <semver>`
- **Response Handling**:
  - `X-CFSM-Auto-Discovery` (`created` | `reused` | `failed[:code]`) + `X-CFSM-Server-Id`: binds and persists `SERVER_ID` on first registration.
  - `X-Ua`: independently syncs custom User-Agent (excluded from `ConfigMD5`).
  - `Date`: used to estimate clock skew `(server_time - local_time)` in seconds.
  - `204 No Content`: config unchanged.
  - `200 OK` (`application/x-www-form-urlencoded`): dynamic config patch verified against `X-Agent-Config-Md5` before applying. Optional `rx_correction`/`tx_correction` are applied and acknowledged via `{ id, secret, rx_correction, tx_correction }`.
  - 旧版 HTTP 200 可返回空体、OK、空对象或布尔值为真的 ok 字段。配置表单须有合法上报周期，有摘要时须匹配。无效 JSON、明确失败、非协议页面、截断或超过 64 KiB 的响应均不确认，也不应用响应头或配置。
  - HTTP 408、425、429、5xx、网络异常及未确认响应将本批历史样本和最新样本一次写入当前归属的有界队列。其他 4xx 不入队。禁止跟随重定向。实时上报恢复后由后台补传已关闭的桶，沿用下方的独立确认规则。

### 月账可用性

HTTP 与 WSS 的 `metrics`、每个 `samples[].metrics` 和 history 补传的每个 `points[]` 独立表达月账。配置版本仍为 7，补传版本仍为 1。

| 条件 | 线上字段 | 面板处理 |
| --- | --- | --- |
| 已知累计、首次无文件、真实清零或新账期 | `net_rx_monthly` 与 `net_tx_monthly` 均为字节数，允许 0，无标记 | 沿用原有展示、预测与阈值判断 |
| 冷启动读账失败，尚未合账 | 仅传 `net_monthly_unavailable: true`，省略两个累计值 | 两项存 NULL，显示未知，保留告警去重，继续处理其他指标 |
| 读回旧账或显式校正后 | 恢复两个数值，无标记 | 按本次累计判断，保留同键历史 |

仅严格布尔值 `true` 表示未知。关闭周期重置（`RESET_DAY=0`）仍继续累计。写盘失败时已知的内存累计仍有效。
批次存在时末项与当前帧一致。接收方按毫秒时间戳整组选择，顶层与子样本同刻以顶层为准。禁止将不同时间的标记和值拼接。
离线 JSONL 保留采样时的状态，CSV 用两个空列表示未知。历史桶取最新样本，日汇总继续使用网卡原始计数差。

⚠️ 先升级面板，再升级探针。旧面板把省略值解释成 0，可能清除去重。旧探针会将故障暂计值当作正常数字，接收方无法追溯区分。回退旧探针前应备份并用新版导出分片，旧版无法读取带未知标记且省略累计的行。

### `ConfigMD5` Canonical Serialization

Must match CFSMX `src/utils/agentConfig.js` byte-for-byte:

```text
collect_interval={}&report_interval={}&reset_day={}&schema_version={}&custom_ct={}&custom_cu={}&custom_cm={}&custom_bd={}&interface={}&node_1={}&node_2={}&node_3={}&node_4={}&connection_mode={}[&wss_report_interval={}]&ping_mode={}[&ping_timeout_ms={}]
```

- `wss_report_interval` is included **only** when `schema_version >= 5` and the server provides it (active WSS `auto` mode).
- `ping_timeout_ms` (`1000..=10000`, default `3000`) is included **only** when `schema_version >= 8`. Legacy v3–v7 panels/agents omit it and preserve exact legacy `ConfigMD5` hashes.
- `rx_correction`, `tx_correction`, `ua`, `ping_source`, `account_scope`, `auto_update`, `update_proxy` are **excluded** from `ConfigMD5`.
- Golden reference vectors verified against Node/CFSMX:
  - WSS `auto` vector -> `095d847e93174fdcb7cc2947587e0d7d`
  - HTTP-only vector -> `17d165a2600d358a921258e65d26489a`

### WSS `/update` Handshake

- URL derived from `WORKER_URL`: `https://` -> `wss://` (or `http://` -> `ws://`), preserving custom path `/u/<path>`, with query `?config_schema=8&config_md5=<md5>`.
- Handshake headers always include:
  - `X-CFSM-Secret: <secret>` (native compliance with CFSMX handshake auth)
  - `User-Agent: <cfg.ua>`
  - `X-Agent-Config-Schema: 8`
  - `X-Agent-Config-Md5: <md5>`
  - `X-Agent-Version: <semver>`
- Server responds with `101 Switching Protocols` followed by `{"type":"hello","ts":...,"protocol":"update"}`.
- On `409 Conflict` (`wss_schedule_inactive` / `wss_disabled`), agent smoothly falls back to HTTP POST without error spam.
- 每次等待上报确认共用 8 秒期限。订阅提示、校正回执、配置推送和未知帧不确认本次上报。普通 ack 中 persisted 为 false 表示本次未触发历史写入，仍算成功。明确失败或超时先切换 HTTP，只有 HTTP 也未确认且可重试时才写一次队列。

---

## 2. Tiered Rate-Limited Backfill Contract (For CFSMX Stage 2)

When an agent recovers from panel downtime or D1 quota exhaustion, live heartbeats keep **absolute priority**. A background scheduler trickles aggregated offline data at most 1 batch every `20s + random(0..5s)` jitter.

### Endpoint & Authentication

- **Default URL**: `<origin>/api/agent/backfill` derived from `WORKER_URL` (e.g. `https://example.com/u/custom` -> `https://example.com/api/agent/backfill`).
- **Custom Path Compatibility**: Panels using a custom report prefix or proxy route may expose the endpoint at an explicit URL configured via `BACKFILL_URL` / `--backfill-url`.
- **Headers**:
  - `Content-Type: application/json`
  - `X-CFSM-Secret: <secret>` (constant-time verified against `env.API_SECRET`)
  - `X-Agent-Config-Schema: 8`
  - `X-Agent-Version: <semver>`
  - `User-Agent: <cfg.ua>`

### Request Schema (`POST /api/agent/backfill`)

```json
{
  "schema_version": 1,
  "server_id": "srv-demo-001",
  "tier": "history",
  "bucket_seconds": 600,
  "skip_alerts": true,
  "points": [
    {
      "bucket_ts": 1750327200000,
      "sample_count": 30,
      "cpu_avg": 18.42,
      "cpu_max": 41.5,
      "ram_total": 4096,
      "ram_used_avg": 1420,
      "swap_total": 1024,
      "swap_used_avg": 12,
      "disk_total": 40960,
      "disk_used": 12800,
      "disk_max": {
        "read_bps": 1048576,
        "write_bps": 524288,
        "read_iops": 42.5,
        "write_iops": 28.0,
        "await_ms": 1.2,
        "util": 4.5
      },
      "net_in_speed_max": 1250000,
      "net_out_speed_max": 980000,
      "net_rx": 9876543210,
      "net_tx": 1234567890,
      "net_rx_monthly": 456789012,
      "net_tx_monthly": 234567890,
      "processes_max": 142,
      "tcp_conn_max": 38,
      "udp_conn_max": 6,
      "ping_ct_avg": 28,
      "ping_cu_avg": 31,
      "ping_cm_avg": 35,
      "ping_bd_avg": 22,
      "ping_node_1_avg": null,
      "ping_node_2_avg": null,
      "ping_node_3_avg": null,
      "ping_node_4_avg": null,
      "loss_ct_avg": 0,
      "loss_cu_avg": 0,
      "loss_cm_avg": 0,
      "loss_bd_avg": 0,
      "loss_node_1_avg": null,
      "loss_node_2_avg": null,
      "loss_node_3_avg": null,
      "loss_node_4_avg": null
    }
  ]
}
```

For `tier: "daily_rollup"` (`> 7 days` up to `365 days`, `bucket_seconds: 86400`), each point summarizes one full UTC day:

```json
{
  "bucket_ts": 1749513600000,
  "utc_date": "2026-06-10",
  "sample_count": 1440,
  "cpu_avg": 15.2,
  "cpu_max": 64.0,
  "ram_used_avg": 1350,
  "ram_used_max": 1920,
  "ram_total": 4096,
  "disk_used": 12700,
  "disk_total": 40960,
  "net_in_speed_max": 5242880,
  "net_out_speed_max": 3145728,
  "net_rx_delta": 1073741824,
  "net_tx_delta": 536870912,
  "ping_ct_avg": 29,
  "ping_cu_avg": 32,
  "ping_cm_avg": 36,
  "ping_bd_avg": 23,
  "loss_ct_avg": 0,
  "loss_cu_avg": 0,
  "loss_cm_avg": 1,
  "loss_bd_avg": 0
}
```

### Idempotency & Status Codes

- **Idempotency Key**: `(server_id, tier, bucket_ts)` is deterministic across restarts. The CFSMX backend should enforce uniqueness (`INSERT OR IGNORE` / `ON CONFLICT DO NOTHING`) and never fire real-time alert notifications when `skip_alerts: true`.
- **Success (`200 OK`)**:
  ```json
  {
    "ok": true,
    "accepted": 24,
    "deduplicated": 0,
    "highest_bucket_ts": 1750341000000,
    "retry_after_sec": 20
  }
  ```
### 客户端确认与重试边界

- 仅在 HTTP 2xx 且 JSON 明确返回 `ok: true`、非负整数 `accepted + deduplicated` 等于本批点数、`highest_bucket_ts` 等于本批最大桶时间时，才原子保存对应层游标。全量重复也可确认。空体、部分接受、计数溢出、最高桶不匹配和游标保存失败均保留整批幂等重试。
- 404 和 405 兼容旧面板。其他持久 4xx 同样暂停六小时，变更目标或鉴权配置可立即重新探测。408、425、429、5xx、网络异常和无效回执走退避，优先使用秒数形式的 `Retry-After`，范围 10 至 1800 秒。
- 按 UTC 日期分层。今天至 D−7 含首尾走 history，只发已关闭的桶。D−8 起走 daily_rollup。面板按桶起点校验连续 8 天和 366 天，等于下界仍合法。默认本地按日期保留 365 天。两层游标独立。
- 仅在实时上报健康时启动新请求，分片扫描和补传在后台运行。缓存按日期、文件、大小、修改时间和粒度复用聚合点，每次选批重新计算当前开桶与 UTC 日界。追加、轮转和重启后重新读取所需分片。
