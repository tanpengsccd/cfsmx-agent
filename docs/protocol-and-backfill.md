# CFSMX Protocol v7 & Tiered Backfill Contract

This document defines the exact wire compatibility between `cfsmx-agent` (Stage 1) and the CFSMX panel backend (including the Stage 2 backfill endpoint).

## 1. Real-Time Reporting (Schema v7)

### HTTP `POST /update` (and custom `/u/<path>`)

- **Request Headers**:
  - `Content-Type: application/json`
  - `User-Agent: <cfg.ua>` (default: `cfsm`, matching CFSMX WAF whitelist)
  - `X-Agent-Config-Schema: 7`
  - `X-Agent-Config-Md5: <32-hex-md5 or "none">`
  - `X-Agent-Version: <semver>`
- **Response Handling**:
  - `X-CFSM-Auto-Discovery` (`created` | `reused` | `failed[:code]`) + `X-CFSM-Server-Id`: binds and persists `SERVER_ID` on first registration.
  - `X-Ua`: independently syncs custom User-Agent (excluded from `ConfigMD5`).
  - `Date`: used to estimate clock skew `(server_time - local_time)` in seconds.
  - `204 No Content`: config unchanged.
  - `200 OK` (`application/x-www-form-urlencoded`): dynamic config patch verified against `X-Agent-Config-Md5` before applying. Optional `rx_correction`/`tx_correction` are applied and acknowledged via `{ id, secret, rx_correction, tx_correction }`.
  - `429` / `503` / `5xx` / network error: sample is buffered into local `cfsmx-spool`.

### `ConfigMD5` Canonical Serialization

Must match CFSMX `src/utils/agentConfig.js` byte-for-byte:

```text
collect_interval={}&report_interval={}&reset_day={}&schema_version={}&custom_ct={}&custom_cu={}&custom_cm={}&custom_bd={}&interface={}&node_1={}&node_2={}&node_3={}&node_4={}&connection_mode={}[&wss_report_interval={}]&ping_mode={}
```

- `wss_report_interval` is included **only** when `schema_version >= 5` and the server provides it (active WSS `auto` mode).
- `rx_correction`, `tx_correction`, `ua`, `ping_source`, `account_scope`, `auto_update`, `update_proxy` are **excluded** from `ConfigMD5`.
- Golden reference vectors verified against Node/CFSMX:
  - WSS `auto` vector -> `095d847e93174fdcb7cc2947587e0d7d`
  - HTTP-only vector -> `17d165a2600d358a921258e65d26489a`

### WSS `/update` Handshake

- URL derived from `WORKER_URL`: `https://` -> `wss://` (or `http://` -> `ws://`), preserving custom path `/u/<path>`, with query `?config_schema=7&config_md5=<md5>`.
- Handshake headers always include:
  - `X-CFSM-Secret: <secret>` (native compliance with CFSMX handshake auth)
  - `User-Agent: <cfg.ua>`
  - `X-Agent-Config-Schema: 7`
  - `X-Agent-Config-Md5: <md5>`
  - `X-Agent-Version: <semver>`
- Server responds with `101 Switching Protocols` followed by `{"type":"hello","ts":...,"protocol":"update"}`.
- On `409 Conflict` (`wss_schedule_inactive` / `wss_disabled`), agent smoothly falls back to HTTP POST without error spam.

---

## 2. Tiered Rate-Limited Backfill Contract (For CFSMX Stage 2)

When an agent recovers from panel downtime or D1 quota exhaustion, live heartbeats keep **absolute priority**. A background scheduler trickles aggregated offline data at most 1 batch every `20s + random(0..5s)` jitter.

### Endpoint & Authentication

- **Default URL**: `<origin>/api/agent/backfill` derived from `WORKER_URL` (e.g. `https://example.com/u/custom` -> `https://example.com/api/agent/backfill`).
- **Custom Path Compatibility**: Panels using a custom report prefix or proxy route may expose the endpoint at an explicit URL configured via `BACKFILL_URL` / `--backfill-url`.
- **Headers**:
  - `Content-Type: application/json`
  - `X-CFSM-Secret: <secret>` (constant-time verified against `env.API_SECRET`)
  - `X-Agent-Config-Schema: 7`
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
- **Unsupported Panel (`404` / `405`)**: Agent silently marks the panel as backfill-unsupported and re-probes every 6 hours.
- **Throttled / Unavailable (`429` / `503` / `5xx`)**: Agent pauses backfill with exponential backoff (honoring `Retry-After` if provided) while live heartbeats remain unaffected.
