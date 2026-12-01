use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{PurgeError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsStats {
    pub mount_point: String,
    pub filesystem_type: String,
    pub block_size: u64,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub total_files: u64,
    pub free_files: u64,
}

impl FsStats {
    #[must_use]
    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes as f64 / self.total_bytes as f64 * 100.0
        }
    }
}

pub fn statfs(path: &Path) -> Result<FsStats> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PurgeError::InvalidInput("path contains a NUL byte".into()))?;
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is valid and stats is a writable, properly aligned value.
    if unsafe { libc::statfs(c_path.as_ptr(), &raw mut stats) } != 0 {
        return Err(PurgeError::io(path, std::io::Error::last_os_error()));
    }
    let block_size = u64::from(stats.f_bsize);
    let total_bytes = stats.f_blocks.saturating_mul(block_size);
    let free_bytes = stats.f_bfree.saturating_mul(block_size);
    let available_bytes = stats.f_bavail.saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    // SAFETY: f_fstypename and f_mntonname are fixed-size NUL-terminated arrays.
    let filesystem_type = unsafe { std::ffi::CStr::from_ptr(stats.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: same as above.
    let mount_point = unsafe { std::ffi::CStr::from_ptr(stats.f_mntonname.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok(FsStats {
        mount_point,
        filesystem_type,
        block_size,
        total_bytes,
        free_bytes,
        available_bytes,
        used_bytes,
        total_files: stats.f_files,
        free_files: stats.f_ffree,
    })
}

#[must_use]
pub fn free_space(path: &Path) -> Option<u64> {
    statfs(path).ok().map(|stats| stats.available_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_statfs_has_capacity() {
        let stats = statfs(Path::new("/")).unwrap();
        assert!(stats.total_bytes > 0);
        assert!(stats.used_bytes <= stats.total_bytes);
        assert!(!stats.filesystem_type.is_empty());
    }
}
