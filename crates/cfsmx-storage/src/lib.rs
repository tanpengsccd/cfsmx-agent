//! 探针自己的持久化文件。禁止通过链接修改第三方文件。
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use tempfile::NamedTempFile;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// 仅给新建目录设置私有权限，不修改用户提供的目录。
pub fn create_dir(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut opts = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        opts.mode(0o700);
    }
    opts.recursive(true).create(path)
}

fn regular(meta: &fs::Metadata) -> io::Result<()> {
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular agent file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing shared file",
            ));
        }
    }
    Ok(())
}

fn check(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => regular(&meta),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn private(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    regular(&meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o7777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn open(path: &Path, opts: &mut OpenOptions) -> io::Result<File> {
    check(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    private(&f)?;
    Ok(f)
}

/// 仅对已确认属于本实例的文件收紧旧权限。
pub fn protect(path: &Path) -> io::Result<()> {
    open(path, OpenOptions::new().read(true)).map(drop)
}

/// 读取并保护私有数据。仅文件不存在时返回 None。
pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut f = match open(path, OpenOptions::new().read(true)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    Ok(Some(data))
}

/// 在首字节落盘前限制权限，兼容旧的多成员 gzip 文件。
pub fn append(path: &Path) -> io::Result<File> {
    create_dir(parent(path))?;
    open(path, OpenOptions::new().create(true).append(true))
}

/// 已明确选择的导出文件，在截断前先验证并限制权限。
pub fn output(path: &Path) -> io::Result<File> {
    let f = open(path, OpenOptions::new().write(true).create(true))?;
    f.set_len(0)?;
    Ok(f)
}

/// 只读打开分片，不跟随链接，不更改文件权限。
pub fn reader(path: &Path) -> io::Result<File> {
    check(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    regular(&f.metadata()?)?;
    Ok(f)
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn private_temp(dir: &Path) -> io::Result<NamedTempFile> {
    let tmp = NamedTempFile::new_in(dir)?;
    private(tmp.as_file())?;
    Ok(tmp)
}

/// 同目录独占临时文件，刷盘后原子替换。失败时自动回收临时文件。
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = parent(path);
    create_dir(dir)?;
    check(path)?;
    let mut tmp = private_temp(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    #[cfg(unix)]
    sync_dir(dir)?;
    Ok(())
}

fn quarantine_dir(path: &Path) -> io::Result<std::path::PathBuf> {
    protect(path)?;
    let dir = parent(path).join("corrupt");
    create_dir(&dir)?;
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid quarantine directory",
        ));
    }
    Ok(dir)
}

// 摘要只用于识别同一份损坏原件，写回失败时重试不重复占用磁盘。
fn content_digest(file: &mut File) -> io::Result<String> {
    let mut digest = Sha256::new();
    io::copy(file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

/// 先保存原件，再原子替换活动文件。任一步失败时至少有一份完整原件。
pub fn repair(path: &Path, recovered: &[u8]) -> io::Result<()> {
    let dir = quarantine_dir(path)?;
    let mut original = reader(path)?;
    let digest = content_digest(&mut original)?;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(&digest);
    let backup = dir.join(name);
    if backup.try_exists()? {
        protect(&backup)?;
        if content_digest(&mut reader(&backup)?)? != digest {
            return Err(io::Error::other("隔离原件内容不匹配，已停止修复"));
        }
    } else {
        let mut temp = private_temp(&dir)?;
        original.rewind()?;
        io::copy(&mut original, temp.as_file_mut())?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(&backup).map_err(|err| err.error)?;
    }
    // 备份已核验或持久化，释放原件以允许 Windows 替换目标。
    drop(original);
    #[cfg(unix)]
    {
        sync_dir(&dir)?;
        sync_dir(parent(path))?;
    }
    replace(path, recovered)
}

/// 隔离损坏的自有文件，保留原始字节，使用不同的随机名称。
pub fn quarantine(path: &Path) -> io::Result<()> {
    let dir = quarantine_dir(path)?;
    let mut prefix = path.file_name().unwrap_or_default().to_os_string();
    prefix.push(".");
    let dest = tempfile::Builder::new()
        .prefix(&prefix)
        .tempfile_in(&dir)?
        .into_temp_path()
        .keep()
        .map_err(|err| err.error)?;
    if let Err(err) = fs::rename(path, &dest) {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    #[cfg(unix)]
    {
        sync_dir(&dir)?;
        sync_dir(parent(path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_repair_reuses_verified_private_backup() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("2026-12-27.jsonl.gz");
        let corrupt = root.path().join("corrupt");
        fs::write(&path, b"damaged")?;
        repair(&path, b"repaired")?;
        let backup = fs::read_dir(&corrupt)?.next().unwrap()?.path();
        assert_eq!(fs::read(&backup)?, b"damaged");
        // 模拟原件已同步、替换尚未发生时重启。
        fs::write(&path, b"damaged")?;
        repair(&path, b"repaired")?;
        assert_eq!(fs::read_dir(&corrupt)?.count(), 1);
        assert_eq!(fs::read(&path)?, b"repaired");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in [&path, &backup] {
                assert_eq!(fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
            }
        }
        fs::write(&backup, b"different")?;
        fs::write(&path, b"damaged")?;
        assert!(repair(&path, b"repaired").is_err());
        assert_eq!(fs::read(&path)?, b"damaged");
        assert_eq!(fs::read(backup)?, b"different");
        Ok(())
    }

    #[test]
    fn private_temp_is_exclusive_and_failure_keeps_the_previous_snapshot() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("traffic.json");
        replace(&path, b"previous")?;
        let tmp = private_temp(dir.path())?;
        let other = private_temp(dir.path())?;
        assert_ne!(tmp.path(), other.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                tmp.as_file().metadata()?.permissions().mode() & 0o777,
                0o600
            );
        }
        let obstacle = dir.path().join("blocked");
        fs::create_dir(&obstacle)?;
        assert!(tmp.persist(&obstacle).is_err());
        drop(other);
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        assert_eq!(fs::read(&path)?, b"previous");
        replace(&path, b"next")?;
        assert_eq!(fs::read(path)?, b"next");
        Ok(())
    }
}
