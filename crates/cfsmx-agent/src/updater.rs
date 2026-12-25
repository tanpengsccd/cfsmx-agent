//! Multi-mirror fallback downloader, binary magic + SHA-256 verification,
//! and six-step atomic self-update with automatic `.prev` rollback.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::cli::ReleaseChannel;
use crate::AGENT_VERSION;

/// Upstream GitHub repository slug.
pub const GITHUB_REPO: &str = "tanpengsccd/cfsmx-agent";
/// Built-in public GitHub proxy fallback mirrors (used only after explicit mirror and direct GitHub fail).
pub const DEFAULT_FALLBACK_MIRRORS: &[&str] = &["https://gh-proxy.org", "https://hk.gh-proxy.org"];

/// Platform binary asset name matching `.github/workflows/release.yml`.
#[must_use]
pub fn current_platform_asset_name() -> &'static str {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match (os, arch) {
        ("linux", "aarch64") => "cfsmx-agent-linux-arm64",
        ("linux", "arm") => "cfsmx-agent-linux-armv7",
        ("macos", "x86_64") => "cfsmx-agent-darwin-amd64",
        ("macos", "aarch64") => "cfsmx-agent-darwin-arm64",
        ("windows", "x86_64") => "cfsmx-agent-windows-amd64.exe",
        ("windows", "aarch64") => "cfsmx-agent-windows-arm64.exe",
        _ => "cfsmx-agent-linux-amd64",
    }
}

/// Validates executable file header magic bytes BEFORE SHA-256 verification
/// so mirror HTML error pages or corrupted payloads are immediately rejected.
pub fn validate_binary_magic(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 4 {
        bail!("downloaded payload too small ({} bytes)", bytes.len());
    }
    let m = &bytes[0..4];
    let is_elf = m == b"\x7fELF";
    let is_pe = bytes[0..2] == *b"MZ";
    let is_macho = matches!(
        m,
        [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
            | [0xCE | 0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    );
    if !(is_elf || is_pe || is_macho) {
        let preview: String = bytes
            .iter()
            .take(32)
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        bail!(
            "invalid executable magic header {m:02x?} (preview: '{preview}') — mirror may have returned HTML"
        );
    }
    Ok(())
}

/// Computes lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Parses a `checksums.txt` file (`<sha256>  <filename>`) and looks up `asset_name`.
#[must_use]
pub fn lookup_checksum(checksums_txt: &str, asset_name: &str) -> Option<String> {
    for line in checksums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Builds the ordered download URL list following priority:
/// 1. Explicit `--mirror` / `UPDATE_PROXY`
/// 2. Direct GitHub Releases
/// 3. Built-in public proxies
#[must_use]
pub fn build_download_candidates(
    github_url: &str,
    explicit_mirror: &str,
    fallback_mirrors: &[&str],
) -> Vec<String> {
    let mut urls = Vec::new();
    let mirror = explicit_mirror.trim().trim_end_matches('/');
    if !mirror.is_empty() {
        urls.push(apply_mirror(mirror, github_url));
    }
    urls.push(github_url.to_owned());
    for &fb in fallback_mirrors {
        let trimmed = fb.trim().trim_end_matches('/');
        if !trimmed.is_empty() && trimmed != mirror {
            urls.push(apply_mirror(trimmed, github_url));
        }
    }
    urls
}

fn apply_mirror(mirror_base: &str, target_url: &str) -> String {
    format!("{mirror_base}/{target_url}")
}

/// Downloads bytes from the first candidate URL that responds with HTTP 200,
/// automatically failing over on `503`/`5xx`/404/network timeout.
pub async fn download_with_failover(
    client: &reqwest::Client,
    candidates: &[String],
) -> Result<(Vec<u8>, String)> {
    let mut errors = Vec::new();
    for url in candidates {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(bytes) => {
                    info!(url = %url, bytes = bytes.len(), "downloaded update artifact");
                    return Ok((bytes.to_vec(), url.clone()));
                }
                Err(err) => {
                    warn!(url = %url, error = %err, "failed reading body from update mirror; trying next");
                    errors.push(format!("{url}: body error: {err}"));
                }
            },
            Ok(resp) => {
                let code = resp.status().as_u16();
                warn!(url = %url, status = code, "update mirror returned non-200; trying next");
                errors.push(format!("{url}: HTTP {code}"));
            }
            Err(err) => {
                warn!(url = %url, error = %err, "update mirror unreachable; trying next");
                errors.push(format!("{url}: {err}"));
            }
        }
    }
    bail!("all update sources failed: {}", errors.join("; "))
}

/// Six-step atomic binary update transaction with automatic `.prev` rollback:
/// 1. Stage payload to `<target>.staging` (same directory = same filesystem)
/// 2. Validate binary magic header + SHA-256 digest
/// 3. Mark executable (`0755` on Unix) and backup current binary to `<target>.prev`
/// 4. Atomic `rename(<staging>, <target>)`
/// 5. Probe new binary (`probe_fn`)
/// 6. On any failure after step 4, rollback `<target>.prev` -> `<target>` and clean `.staging`
pub fn apply_atomic_update<F>(
    target_binary: &Path,
    new_bytes: &[u8],
    expected_sha256: &str,
    probe_fn: F,
) -> Result<()>
where
    F: FnOnce(&Path) -> Result<()>,
{
    // Step 2a: Magic header check BEFORE touching disk
    validate_binary_magic(new_bytes)?;

    // Step 2b: SHA-256 integrity verification
    let actual_sha = sha256_hex(new_bytes);
    let expected_lower = expected_sha256.trim().to_ascii_lowercase();
    if actual_sha != expected_lower {
        bail!("SHA-256 mismatch: expected {expected_lower}, actual {actual_sha}");
    }

    let parent = target_binary
        .parent()
        .context("target binary path has no parent directory")?;
    fs::create_dir_all(parent)?;

    let file_name = target_binary
        .file_name()
        .and_then(|n| n.to_str())
        .context("target binary path has invalid filename")?;
    let staging_path = parent.join(format!("{file_name}.staging"));
    let prev_path = parent.join(format!("{file_name}.prev"));

    // Step 1: Write to same-filesystem `.staging`
    {
        let mut file = File::create(&staging_path)
            .with_context(|| format!("failed to create staging file {}", staging_path.display()))?;
        file.write_all(new_bytes)?;
        file.sync_all()?;
    }

    // Step 3a: Executable permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755))?;
    }

    // Step 3b: Backup current active binary to `.prev`
    let had_existing = target_binary.exists();
    if had_existing {
        let _ = fs::remove_file(&prev_path);
        fs::copy(target_binary, &prev_path).with_context(|| {
            format!("failed to backup active binary to {}", prev_path.display())
        })?;
    }

    // Step 4: Atomic rename into place
    if let Err(err) = fs::rename(&staging_path, target_binary) {
        let _ = fs::remove_file(&staging_path);
        bail!("atomic rename failed: {err}");
    }

    // Step 5: Probe newly replaced binary
    if let Err(probe_err) = probe_fn(target_binary) {
        warn!(error = %probe_err, "new binary probe failed; rolling back to .prev");
        // Step 6: Automatic rollback
        if had_existing && prev_path.exists() {
            if let Err(rb_err) = fs::rename(&prev_path, target_binary) {
                bail!("update probe failed ({probe_err}) AND rollback failed ({rb_err})");
            }
        }
        let _ = fs::remove_file(&staging_path);
        bail!("new binary probe failed (rolled back to .prev): {probe_err}");
    }

    let _ = fs::remove_file(&staging_path);
    Ok(())
}

/// Default live probe: executes `<binary> version` and verifies exit code 0.
pub fn probe_binary_version(binary: &Path) -> Result<()> {
    let output = Command::new(binary)
        .arg("version")
        .output()
        .with_context(|| format!("failed to spawn {}", binary.display()))?;
    if !output.status.success() {
        bail!("probe `version` exited with {}", output.status);
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    prerelease: bool,
    draft: bool,
}

/// Resolves the latest release tag for `channel` (`stable` or `beta`) from GitHub Releases API.
pub async fn resolve_latest_tag(
    client: &reqwest::Client,
    channel: ReleaseChannel,
    explicit_mirror: &str,
) -> Result<String> {
    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=20");
    let candidates = build_download_candidates(&api_url, explicit_mirror, &[]);
    let (bytes, _) = download_with_failover(client, &candidates).await?;
    let releases: Vec<GitHubRelease> =
        serde_json::from_slice(&bytes).context("failed to parse GitHub Releases API JSON")?;
    for rel in releases {
        if rel.draft {
            continue;
        }
        match channel {
            ReleaseChannel::Stable if !rel.prerelease => return Ok(rel.tag_name),
            ReleaseChannel::Beta => return Ok(rel.tag_name),
            ReleaseChannel::Stable => {}
        }
    }
    bail!(
        "no matching release found for channel '{}'",
        channel.as_str()
    )
}

/// High-level update check & atomic self-update command entry point.
pub async fn run_update(
    target_binary: &Path,
    channel: ReleaseChannel,
    explicit_mirror: &str,
    explicit_tag: Option<&str>,
    dry_run: bool,
) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(format!("cfsmx-agent/{AGENT_VERSION}"))
        .build()?;

    let tag = match explicit_tag {
        Some(t) if !t.trim().is_empty() => t.trim().to_owned(),
        _ => resolve_latest_tag(&client, channel, explicit_mirror).await?,
    };

    let current_tag = format!("v{AGENT_VERSION}");
    if tag == current_tag && explicit_tag.is_none() {
        return Ok(format!("Already up to date ({current_tag})"));
    }

    let asset = current_platform_asset_name();
    let checksums_url =
        format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/checksums.txt");
    let checksum_candidates =
        build_download_candidates(&checksums_url, explicit_mirror, DEFAULT_FALLBACK_MIRRORS);
    let (checksums_bytes, checksum_src) =
        download_with_failover(&client, &checksum_candidates).await?;
    let checksums_txt =
        String::from_utf8(checksums_bytes).context("checksums.txt is not valid UTF-8")?;
    let expected_sha = lookup_checksum(&checksums_txt, asset).with_context(|| {
        format!("asset '{asset}' not found in checksums.txt from {checksum_src}")
    })?;

    if dry_run {
        return Ok(format!(
            "Dry-run OK: tag={tag}, asset={asset}, sha256={expected_sha} (current={current_tag})"
        ));
    }

    let asset_url = format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/{asset}");
    let asset_candidates =
        build_download_candidates(&asset_url, explicit_mirror, DEFAULT_FALLBACK_MIRRORS);
    let (bin_bytes, bin_src) = download_with_failover(&client, &asset_candidates).await?;

    apply_atomic_update(
        target_binary,
        &bin_bytes,
        &expected_sha,
        probe_binary_version,
    )?;
    Ok(format!(
        "Updated {} to {tag} from {bin_src} (sha256={expected_sha})",
        target_binary.display()
    ))
}

/// Helper returning the current executable path for self-updates.
pub fn current_exe_path() -> Result<PathBuf> {
    std::env::current_exe().context("cannot determine current executable path")
}
