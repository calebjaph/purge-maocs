use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessCheck {
    pub path: String,
    pub exists: bool,
    pub readable: bool,
    pub writable: bool,
    pub detail: Option<String>,
}

#[must_use]
pub fn probe(path: &Path) -> AccessCheck {
    let metadata = std::fs::symlink_metadata(path);
    let exists = metadata.is_ok();
    let (readable, read_error) = match std::fs::read_dir(path) {
        Ok(_) => (true, None),
        Err(error) => (false, Some(error.to_string())),
    };
    let writable = parent_writable(path);
    AccessCheck {
        path: path.display().to_string(),
        exists,
        readable,
        writable,
        detail: read_error,
    }
}

#[must_use]
pub fn parent_writable(path: &Path) -> bool {
    let parent = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    access_mode(parent, libc::W_OK)
}

#[must_use]
pub fn readable(path: &Path) -> bool {
    access_mode(path, libc::R_OK)
}

#[must_use]
pub fn writable(path: &Path) -> bool {
    access_mode(path, libc::W_OK)
}

#[must_use]
fn access_mode(path: &Path, mode: libc::c_int) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: c_path is a valid C string.
    unsafe { libc::access(c_path.as_ptr(), mode) == 0 }
}

/// Locations that commonly identify Full Disk Access requirements.
/// Purge reports this as an estimate and never attempts to bypass TCC.
#[must_use]
pub fn full_disk_access_hint(home: &Path) -> AccessCheck {
    let probe_path = home
        .join("Library")
        .join("Application Support")
        .join("com.apple.TCC");
    probe(&probe_path)
}

#[must_use]
pub fn writable_locations() -> Vec<PathBuf> {
    let mut locations = Vec::new();
    if let Some(home) = dirs::home_dir() {
        locations.push(home.join("Library/Caches"));
        locations.push(home.join("Library/Logs"));
    }
    locations.push(PathBuf::from("/Library/Caches"));
    locations.push(PathBuf::from("/Library/Logs"));
    locations.retain(|path| path.exists());
    locations
}

pub fn require_not_root() -> Result<()> {
    if crate::platform::macos::darwin::is_root() {
        return Err(crate::error::PurgeError::Safety(
            "destructive operations are disabled when running as root; Purge never escalates privileges"
                .into(),
        ));
    }
    Ok(())
}
