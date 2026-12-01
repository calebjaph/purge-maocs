use std::path::{Path, PathBuf};

use crate::error::{IoContext, PurgeError, Result};
use crate::util::fs::ensure_private_dir;
use crate::util::path::expand_path;

/// All mutable and read-only locations used by Purge.
///
/// Tests and packaging can relocate these locations through environment
/// variables. Relocating them never broadens the safety policy.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub db_file: PathBuf,
    pub last_scan_file: PathBuf,
    pub quarantine_dir: PathBuf,
    pub log_dir: PathBuf,
    pub log_file: PathBuf,
    pub operation_lock_file: PathBuf,
    pub schedule_plist: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Result<Self> {
        let home = match std::env::var_os("PURGE_HOME") {
            Some(value) if !value.is_empty() => expand_path(Path::new(&value))?,
            _ => dirs::home_dir()
                .ok_or_else(|| PurgeError::Message("unable to determine home directory".into()))?,
        };
        if !home.is_absolute() {
            return Err(PurgeError::Config("home directory must be absolute".into()));
        }
        let config_dir =
            env_dir("PURGE_CONFIG_DIR").unwrap_or_else(|| home.join(".config").join("purge"));
        let data_dir = env_dir("PURGE_DATA_DIR").unwrap_or_else(|| {
            home.join("Library")
                .join("Application Support")
                .join("Purge")
        });
        let quarantine_dir =
            env_dir("PURGE_QUARANTINE_DIR").unwrap_or_else(|| data_dir.join("Quarantine"));
        let config_file = config_dir.join("config.toml");
        let db_file = data_dir.join("history.db");
        let last_scan_file = data_dir.join("last_scan.json");
        let log_dir = data_dir.join("logs");
        let log_file = log_dir.join("purge.log");
        let operation_lock_file = data_dir.join("operation.lock");
        let schedule_plist = home
            .join("Library")
            .join("LaunchAgents")
            .join("com.purge-cli.scan.plist");
        Ok(Self {
            home,
            config_dir,
            config_file,
            data_dir,
            db_file,
            last_scan_file,
            quarantine_dir,
            log_dir,
            log_file,
            operation_lock_file,
            schedule_plist,
        })
    }

    /// Creates all private data directories. Quarantine is always owner-only.
    pub fn ensure_layout(&self) -> Result<()> {
        ensure_private_dir(&self.data_dir)?;
        ensure_private_dir(&self.log_dir)?;
        ensure_private_dir(&self.quarantine_dir)?;
        ensure_private_dir(&self.quarantine_dir.join("items"))?;
        if !self.config_dir.exists() {
            std::fs::create_dir_all(&self.config_dir).io_context(&self.config_dir)?;
        }
        Ok(())
    }

    /// Ensures the config directory exists and has restrictive permissions.
    pub fn ensure_config_dir(&self) -> Result<()> {
        if !self.config_dir.exists() {
            std::fs::create_dir_all(&self.config_dir).io_context(&self.config_dir)?;
            let mut permissions = std::fs::metadata(&self.config_dir)
                .io_context(&self.config_dir)?
                .permissions();
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o700);
            std::fs::set_permissions(&self.config_dir, permissions).io_context(&self.config_dir)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn quarantine_item_dir(&self, id: &str) -> PathBuf {
        self.quarantine_dir.join("items").join(id)
    }
}

fn env_dir(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_under_data_dir() {
        let paths = AppPaths::discover().unwrap();
        assert!(paths.db_file.starts_with(&paths.data_dir));
        assert!(paths.quarantine_dir.starts_with(&paths.data_dir));
    }
}
