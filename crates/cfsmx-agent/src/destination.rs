//! 按上报地址、有效补传地址与节点归属隔离持久数据。
use std::path::{Path, PathBuf};

use cfsmx_protocol::{derive_backfill_url, AgentConfig};
use cfsmx_spool::{CursorStore, DiskSpaceProvider, SpoolConfig, SpoolError, SpoolStore};
use sha2::{Digest, Sha256};
use url::Url;

/// 本地目录键。只保存摘要，认证密钥和 UA 轮换不改变归属。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination(String);

fn endpoint(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw.trim()) else {
        return raw.trim().to_owned();
    };
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.to_string()
}

impl Destination {
    /// 未发现节点时不允许选择任何已绑定的历史。
    #[must_use]
    pub fn from_config(cfg: &AgentConfig) -> Option<Self> {
        let id = cfg.server_id.trim();
        if id.is_empty() || cfg.worker_url.trim().is_empty() {
            return None;
        }
        let backfill = derive_backfill_url(&cfg.worker_url, &cfg.backfill_url)
            .unwrap_or_else(|_| cfg.backfill_url.clone());
        let mut hash = Sha256::new();
        for field in [
            endpoint(&cfg.worker_url),
            endpoint(&backfill),
            id.to_owned(),
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        Some(Self(format!("node-{}", hex::encode(hash.finalize()))))
    }

    // 发现前的故障样本只归本次运行，重启时不能按空 ID 或显示名猜测归属。
    pub(crate) fn unassigned() -> Self {
        Self(format!(
            "pending-{}",
            hex::encode(rand::random::<[u8; 32]>())
        ))
    }

    /// 返回本节点在指定离线根目录中的独立目录。
    #[must_use]
    pub fn spool_dir(&self, root: &Path) -> PathBuf {
        root.join(&self.0)
    }

    /// 账本沿用配置文件所在目录，独立于离线目录选项。
    #[must_use]
    pub fn traffic_file(&self, legacy: &Path) -> PathBuf {
        legacy.with_file_name(format!("traffic-{}.json", self.0))
    }

    /// 在写入第一个样本之前确定归属。不同节点共用根目录容量上限。
    pub fn open_spool(&self, config: SpoolConfig) -> Result<SpoolStore, SpoolError> {
        SpoolStore::open_partition(config, &self.0)
    }

    pub(crate) fn matches<P: DiskSpaceProvider>(
        &self,
        store: &SpoolStore<P>,
        cursor: &CursorStore,
    ) -> bool {
        store.partition() == Some(self.0.as_str()) && cursor.belongs_to(&store.config().dir)
    }
}
