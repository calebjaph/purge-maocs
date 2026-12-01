use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::platform::macos::apfs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotReport {
    pub snapshots: Vec<String>,
    pub deletion_supported: bool,
    pub notes: Vec<String>,
}

/// Snapshot inventory is informational only. Purge deliberately does not
/// delete APFS or Time Machine snapshots: system/update snapshots are required
/// for recovery, and snapshot deletion can affect bootability.
pub fn report() -> Result<SnapshotReport> {
    let snapshots = apfs::local_snapshots()?;
    Ok(SnapshotReport {
        snapshots,
        deletion_supported: false,
        notes: vec![
            "Local APFS snapshots are reported for transparency only.".into(),
            "Purge never deletes Time Machine, system, update or recovery snapshots.".into(),
            "Use macOS System Settings or tmutil manually if you have a specific recovery plan."
                .into(),
        ],
    })
}
