use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::util::path::path_serde;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IosBackup {
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub name: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    #[serde(with = "path_serde")]
    pub backup_root: PathBuf,
    pub backups: Vec<IosBackup>,
    pub notes: Vec<String>,
}

/// iOS device backups are user data. Purge reports them but never offers a
/// file-level deletion workflow for them.
pub fn report(home: &Path) -> Result<BackupReport> {
    let backup_root = home
        .join("Library")
        .join("Application Support")
        .join("MobileSync")
        .join("Backup");
    let mut backups = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&backup_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            let modified = std::fs::symlink_metadata(&path)
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .map_or_else(
                    || "unknown".into(),
                    crate::util::time::system_time_to_rfc3339,
                );
            backups.push(IosBackup {
                path,
                name,
                modified,
            });
        }
    }
    let mut notes = vec![
        "iOS backups contain personal data and are never cleaned automatically.".into(),
        "Manage them through Finder > Devices or System Settings.".into(),
    ];
    if backups.is_empty() {
        notes.push("No local iOS backups were found.".into());
    }
    Ok(BackupReport {
        backup_root,
        backups,
        notes,
    })
}
