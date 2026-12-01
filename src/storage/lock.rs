use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::{PurgeError, Result};

/// Prevents two destructive Purge processes from running concurrently.
pub struct OperationLock {
    file: File,
    path: PathBuf,
}

impl OperationLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| PurgeError::io(parent, error))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| PurgeError::io(path, error))?;
        // SAFETY: the file descriptor is valid for the lifetime of `file`.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            return Err(PurgeError::Safety(format!(
                "another Purge operation is running ({}); lock: {}",
                error,
                path.display()
            )));
        }
        use std::io::Write;
        let _ = file.set_len(0);
        let _ = writeln!(
            file,
            "pid={} started={}",
            std::process::id(),
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
        let _ = file.sync_all();
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Releases the lock explicitly. The lock is also released when dropped.
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is valid and unlock does not rely on memory.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn prevents_concurrent_operations() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("lock");
        let first = OperationLock::acquire(&path).unwrap();
        assert!(OperationLock::acquire(&path).is_err());
        drop(first);
        assert!(OperationLock::acquire(&path).is_ok());
    }
}
