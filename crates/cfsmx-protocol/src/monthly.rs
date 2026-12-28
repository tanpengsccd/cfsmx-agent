//! 实时样本、离线分片和历史桶共用同一组月账字段。

// 保留现有 Rust 调用方的 u64 字段。其余指标交给各自的 serde 派生实现，
// 月账只能整组写出两个计数或单独的不可用标记。
macro_rules! monthly_wire {
    ($sample:ident, $codec:literal) => {
        impl $sample {
            /// 仅在月账基线已知时返回累计字节数，包含真实的零。
            #[must_use]
            pub fn monthly_totals(&self) -> Option<(u64, u64)> {
                (!self.net_monthly_unavailable)
                    .then_some((self.net_rx_monthly, self.net_tx_monthly))
            }
        }

        impl serde::Serialize for $sample {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                #[derive(serde::Serialize)]
                struct Frame<'a> {
                    #[serde(flatten, with = $codec)]
                    metrics: &'a $sample,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    net_rx_monthly: Option<u64>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    net_tx_monthly: Option<u64>,
                    #[serde(skip_serializing_if = "std::ops::Not::not")]
                    net_monthly_unavailable: bool,
                }
                let (rx, tx) = self.monthly_totals().unzip();
                Frame {
                    metrics: self,
                    net_rx_monthly: rx,
                    net_tx_monthly: tx,
                    net_monthly_unavailable: self.net_monthly_unavailable,
                }
                .serialize(serializer)
            }
        }

        impl<'de> serde::Deserialize<'de> for $sample {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                struct Frame {
                    #[serde(flatten, with = $codec)]
                    metrics: $sample,
                    net_rx_monthly: Option<u64>,
                    net_tx_monthly: Option<u64>,
                    #[serde(default)]
                    net_monthly_unavailable: bool,
                }
                let frame = Frame::deserialize(deserializer)?;
                let mut metrics = frame.metrics;
                if frame.net_monthly_unavailable {
                    metrics.net_monthly_unavailable = true;
                } else if let (Some(rx), Some(tx)) = (frame.net_rx_monthly, frame.net_tx_monthly) {
                    metrics.net_rx_monthly = rx;
                    metrics.net_tx_monthly = tx;
                } else {
                    return Err(serde::de::Error::custom("缺少完整月账或不可用标记"));
                }
                Ok(metrics)
            }
        }
    };
}

pub(crate) use monthly_wire;
