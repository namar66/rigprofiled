use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Atomically writes `data` to `target_path` inside `parent` using an `O_CREAT | O_EXCL`
/// temporary file, `sync_all()`, `rename()`, and directory `fsync()`.
pub(crate) fn write_atomic_in_dir(
    parent: &Path,
    target_path: &Path,
    data: &[u8],
    mode: u32,
) -> Result<(), (PathBuf, std::io::Error)> {
    fs::create_dir_all(parent).map_err(|source| (parent.to_path_buf(), source))?;

    let (tmp_path, mut tmp_file) = create_temp_file(parent, target_path, mode)?;

    let write_result = (|| -> Result<(), std::io::Error> {
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err((tmp_path, source));
    }

    drop(tmp_file);

    if let Err(source) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err((target_path.to_path_buf(), source));
    }

    sync_dir(parent)?;

    Ok(())
}

fn create_temp_file(
    parent: &Path,
    target_path: &Path,
    mode: u32,
) -> Result<(PathBuf, File), (PathBuf, std::io::Error)> {
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rigprofiled.tmp");
    let pid = std::process::id();

    for attempt in 0_u32..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{attempt}"));

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err((tmp_path, source)),
        }
    }

    Err((
        parent.to_path_buf(),
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file for atomic write",
        ),
    ))
}

fn sync_dir(dir: &Path) -> Result<(), (PathBuf, std::io::Error)> {
    let dir_file = File::open(dir).map_err(|source| (dir.to_path_buf(), source))?;
    dir_file
        .sync_all()
        .map_err(|source| (dir.to_path_buf(), source))
}
