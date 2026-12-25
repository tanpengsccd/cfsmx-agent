# cfsmx-agent

[CFSMX](https://github.com/tanpengsccd/CFSMX) 官方全平台纯 Rust 轻量探针（静态零外部依赖、WSS 原生握手鉴权、离线三红线防丢数、平滑迁移旧 `cf-probe` 与六步原子自更新）。

> **开发分支与预发布说明**：当前开发与预览构建统一在 `beta` 分支进行；授权协议为 **MIT Non-Commercial License (MIT-NC)**，详见 [LICENSE](./LICENSE)。

## 核心特性

- **100% 协议兼容（Schema v7）**：字节级对齐 CFSMX `POST /update`、`ConfigMD5`、动态配置同步、自动建号（`X-CFSM-Auto-Discovery` / `X-CFSM-Server-Id`）、自定义 UA（`X-Ua`）及 `wss://` 握手自动携带 `X-CFSM-Secret`。
- **离线三红线持久化（`cfsmx-spool`）**：面板临时超额或断网时自动落盘按 UTC 日期分片的 `.jsonl.gz`，内置三道硬红线（`365 天` / `500 MiB` / `磁盘剩余 ≥5%`，超限 FIFO 淘汰，不足 5% 自动暂停写入保护宿主机磁盘），支持损坏分片自动隔离、`jsonl`/`csv` 全精度导出与恢复后低速分级补传。
- **平滑迁移旧 `cf-probe`**：支持 `cfsmx-agent migrate` 或安装时自动探测同面板 URL 的旧 `cf-probe`，无损继承 `SERVER_ID`、`SECRET`、`WORKER_URL` 与月流量账本，绝不触碰指向其他面板的共存实例。
- **多源自动回退与六步原子自更新**：按 `显式 --mirror → GitHub 直连 → 公共加速源` 自动容灾；先检 ELF/Mach-O/PE 魔数再验 SHA-256，`.staging` 原子替换 + 探活失败自动回滚 `.prev`，支持 `stable` / `beta` 双通道。
- **7 端静态交付 & 三端系统服务**：覆盖 Linux（`amd64`/`arm64`/`armv7` 静态 `musl`，systemd + Alpine OpenRC）、macOS（`amd64`/`arm64`，launchd）、Windows（`amd64`/`arm64`，原生 Service SCM）及 `scratch` 多架构容器镜像（`ghcr.io/tanpengsccd/cfsmx-agent`）。

## 常用命令速查

```bash
# 1. 前台运行（同时兼容旧版 -flag=value 与现代 --flag）
cfsmx-agent run -secret=demo_secret_placeholder -url=https://example.com/update -name=edge-node-01

# 2. 安装为系统服务（支持多面板共存 -instance=<slug> 与冲突策略）
cfsmx-agent install -secret=demo_secret_placeholder -url=https://example.com/update --on-conflict=overwrite
cfsmx-agent install -secret=demo_secret_placeholder -url=https://panel2.example.com/update -instance=panel2 --on-conflict=coexist

# 3. 安全迁移同面板旧 cf-probe（先 --dry-run 预览）
cfsmx-agent migrate --url=https://example.com/update --dry-run
cfsmx-agent migrate --url=https://example.com/update

# 4. 只读一键体检（面板 HTTP/WSS、时钟偏差、目录权限、磁盘剩余 %、服务、GPU）
cfsmx-agent doctor
cfsmx-agent doctor --json

# 5. 导出本地离线高精度 spool 数据
cfsmx-agent export --from=2026-06-01 --to=2026-06-20 --format=csv --output=metrics.csv

# 6. 检查与原子自更新（支持 beta 通道与加速镜像）
cfsmx-agent update --channel=beta --dry-run
cfsmx-agent update --channel=beta --mirror=https://gh-proxy.org

# 7. 查看版本与构建信息
cfsmx-agent version
```

## 文档索引

- [架构设计说明](./docs/architecture.md) — 4 Crate Workspace 结构、离线三红线、六步自更新事务与三端服务生命周期
- [协议与分级补传契约](./docs/protocol-and-backfill.md) — Schema v7、`ConfigMD5` 黄金向量、WSS 握手头与阶段 2 面板 `/api/agent/backfill` 接口规范

## License

Copyright (c) 2026 tanpengsccd. Licensed under **MIT Non-Commercial License (MIT-NC)** — see [LICENSE](./LICENSE).
