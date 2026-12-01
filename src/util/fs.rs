use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{IoContext, PurgeError, Result};

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path).io_context(path)?;
    }
    let metadata = std::fs::symlink_metadata(path).io_context(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PurgeError::Safety(format!(
            "{} is not a real directory",
            path.display()
        )));
    }
    let mut permissions = metadata.permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(path, permissions).io_context(path)?;
    Ok(())
}

pub fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

/// Atomically writes a file by renaming a sibling temporary file.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| PurgeError::InvalidInput("file has no parent directory".into()))?;
    std::fs::create_dir_all(parent).io_context(parent)?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = parent.join(format!(
        ".{}.purge-{}-{stamp}.tmp",
        path.file_name()
            .map_or_else(|| "file".into(), |n| n.to_string_lossy()),
        std::process::id()
    ));
    let mut file = private_file_options()
        .write(true)
        .create_new(true)
        .open(&temp)
        .io_context(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(data).io_context(&temp)?;
        file.sync_all().io_context(&temp)?;
        drop(file);
        std::fs::rename(&temp, path).io_context(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

pub fn read_to_string_limited(path: &Path, limit: usize) -> Result<String> {
    let mut file = File::open(path).io_context(path)?;
    let metadata = file.metadata().io_context(path)?;
    if metadata.len() > limit as u64 {
        return Err(PurgeError::InvalidInput(format!(
            "{} is larger than the {} byte report limit",
            path.display(),
            limit
        )));
    }
    let mut buffer = String::new();
    file.read_to_string(&mut buffer).io_context(path)?;
    Ok(buffer)
}

#[must_use]
pub fn exists_no_follow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

#[must_use]
pub fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Removes a tree without following symlinks. Refuses a symlink root.
///
/// This is used only for Purge-owned quarantine payloads and explicit
/// `--permanent` operations that have already been validated and revalidated.
pub fn remove_tree_no_follow(path: &Path) -> Result<u64> {
    let metadata = std::fs::symlink_metadata(path).io_context(path)?;
    if metadata.file_type().is_symlink() {
        return Err(PurgeError::Safety(format!(
            "refusing to recursively delete symlink {}",
            path.display()
        )));
    }
    let root_dev = metadata.dev();
    ensure_single_device(path, root_dev)?;
    remove_tree_inner(path, root_dev)
}

fn ensure_single_device(path: &Path, root_dev: u64) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path).io_context(path)?;
    if metadata.dev() != root_dev {
        return Err(PurgeError::Safety(format!(
            "refusing to delete across a mount point: {}",
            path.display()
        )));
    }
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        for entry in std::fs::read_dir(path).io_context(path)? {
            let entry = entry.io_context(path)?;
            ensure_single_device(&entry.path(), root_dev)?;
        }
    }
    Ok(())
}

fn remove_tree_inner(path: &Path, root_dev: u64) -> Result<u64> {
    let metadata = std::fs::symlink_metadata(path).io_context(path)?;
    if metadata.file_type().is_symlink() {
        return Err(PurgeError::Safety(format!(
            "refusing to recursively delete symlink {}",
            path.display()
        )));
    }
    if metadata.dev() != root_dev {
        return Err(PurgeError::Safety(format!(
            "refusing to cross a mount point while deleting: {}",
            path.display()
        )));
    }
    let allocated = metadata.blocks().saturating_mul(512);
    if metadata.is_dir() {
        let mut freed = allocated;
        for entry in std::fs::read_dir(path).io_context(path)? {
            let entry = entry.io_context(path)?;
            let child = entry.path();
            let child_meta = std::fs::symlink_metadata(&child).io_context(&child)?;
            if child_meta.dev() != root_dev {
                return Err(PurgeError::Safety(format!(
                    "refusing to delete across a mount point: {}",
                    child.display()
                )));
            }
            if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
                std::fs::remove_file(&child).io_context(&child)?;
                freed = freed.saturating_add(child_meta.blocks().saturating_mul(512));
            } else {
                freed = freed.saturating_add(remove_tree_inner(&child, root_dev)?);
            }
        }
        std::fs::remove_dir(path).io_context(path)?;
        Ok(freed)
    } else {
        std::fs::remove_file(path).io_context(path)?;
        Ok(allocated)
    }
}

#[must_use]
pub fn sibling_temp_path(parent: &Path, label: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    parent.join(format!(".{label}.purge-{}-{stamp}.tmp", std::process::id()))
}

pub fn copy_permissions(from: &Path, to: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(from).io_context(from)?;
    std::fs::set_permissions(to, metadata.permissions()).io_context(to)
}

pub fn file_mode(path: &Path) -> Result<u32> {
    Ok(std::fs::symlink_metadata(path)
        .io_context(path)?
        .permissions()
        .mode())
}

use std::os::unix::fs::MetadataExt;

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn atomic_write_replaces_content() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "two");
    }

    #[test]
    fn remove_tree_does_not_follow_symlinks() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"keep me").unwrap();
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&outside, victim.join("link")).unwrap();
        remove_tree_no_follow(&victim).unwrap();
        assert!(outside.exists());
    }
}
