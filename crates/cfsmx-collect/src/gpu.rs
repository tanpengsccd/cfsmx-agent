//! NVIDIA GPU probing via `nvidia-smi` with strict 2-second timeout and graceful fallback.

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use tokio::process::Command;

#[cfg(any(target_os = "linux", target_os = "windows"))]
const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(2);

/// Parsed single GPU entry returned by `nvidia-smi`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuDeviceInfo {
    /// GPU model name.
    pub name: String,
    /// GPU core utilization percentage.
    pub util: f64,
    /// Memory used in MiB.
    pub mem_used_mb: u64,
    /// Total memory in MiB.
    pub mem_total_mb: u64,
    /// Core temperature in Celsius (if available).
    pub temp_c: Option<f64>,
}

/// Diagnostic result of probing NVIDIA GPU availability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuProbeStatus {
    /// NVIDIA GPU(s) detected and formatted as compact summary JSON.
    Available {
        /// Number of GPUs detected.
        count: usize,
        /// JSON string ready for `metrics.gpu_info`.
        summary_json: String,
    },
    /// No `nvidia-smi` binary found or no GPU present (normal on CPU-only servers).
    Unavailable(String),
}

/// Probes NVIDIA GPUs with a strict 2-second timeout; never panics or returns an error.
pub async fn probe_nvidia_gpu() -> GpuProbeStatus {
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        GpuProbeStatus::Unavailable("nvidia-smi not applicable on this OS".to_owned())
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        let mut cmd = Command::new("nvidia-smi");
        cmd.args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ]);
        cmd.kill_on_drop(true);

        let Ok(result) = tokio::time::timeout(NVIDIA_SMI_TIMEOUT, cmd.output()).await else {
            return GpuProbeStatus::Unavailable("nvidia-smi timed out after 2s".to_owned());
        };
        let Ok(output) = result else {
            return GpuProbeStatus::Unavailable("nvidia-smi not installed".to_owned());
        };
        if !output.status.success() {
            return GpuProbeStatus::Unavailable(format!(
                "nvidia-smi exited with {}",
                output.status
            ));
        }

        let devices = parse_nvidia_smi_csv(&String::from_utf8_lossy(&output.stdout));
        if devices.is_empty() {
            return GpuProbeStatus::Unavailable("no NVIDIA GPUs reported".to_owned());
        }
        let summary_json = serde_json::to_string(&devices).unwrap_or_default();
        GpuProbeStatus::Available {
            count: devices.len(),
            summary_json,
        }
    }
}

/// Parses `nvidia-smi --format=csv,noheader,nounits` stdout lines.
#[must_use]
pub fn parse_nvidia_smi_csv(stdout: &str) -> Vec<GpuDeviceInfo> {
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 4 {
            continue;
        }
        let name = cols[0];
        if name.is_empty() {
            continue;
        }
        let util = cols[1].parse::<f64>().unwrap_or(0.0);
        let mem_used_mb = cols[2].parse::<f64>().unwrap_or(0.0).round() as u64;
        let mem_total_mb = cols[3].parse::<f64>().unwrap_or(0.0).round() as u64;
        let temp_c = cols.get(4).and_then(|s| s.parse::<f64>().ok());
        devices.push(GpuDeviceInfo {
            name: name.to_owned(),
            util,
            mem_used_mb,
            mem_total_mb,
            temp_c,
        });
    }
    devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_csv() {
        let sample = "NVIDIA RTX 4090, 35, 4096, 24564, 52\nTesla T4, 0, 128, 15360, [N/A]\n";
        let gpus = parse_nvidia_smi_csv(sample);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].name, "NVIDIA RTX 4090");
        assert_eq!(gpus[0].mem_used_mb, 4096);
        assert_eq!(gpus[0].temp_c, Some(52.0));
        assert_eq!(gpus[1].temp_c, None);
    }
}
