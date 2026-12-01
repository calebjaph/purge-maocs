use std::path::Path;
use std::time::Duration;

use plist::Value;
use serde::{Deserialize, Serialize};

use crate::error::{PurgeError, Result};
use crate::platform::macos::filesystem::{statfs, FsStats};
use crate::util::exec::run_capture;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub mount_point: String,
    pub volume_name: Option<String>,
    pub device_node: Option<String>,
    pub filesystem: String,
    pub filevault: Option<bool>,
    pub writable: Option<bool>,
    pub apfs_container_free: Option<u64>,
    pub apfs_container_reference: Option<String>,
    pub snapshot: Option<String>,
    pub sealed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApfsVolume {
    pub name: String,
    pub device: String,
    pub roles: Vec<String>,
    pub capacity_in_use: u64,
    pub capacity_quota: u64,
    pub capacity_reserve: u64,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApfsContainer {
    pub reference: String,
    pub capacity_ceiling: u64,
    pub capacity_free: u64,
    pub volumes: Vec<ApfsVolume>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskReport {
    pub stats: FsStats,
    pub volume: Option<VolumeInfo>,
    pub containers: Vec<ApfsContainer>,
    pub local_snapshots: Vec<String>,
    pub notes: Vec<String>,
}

pub fn disk_report(mount: &Path) -> Result<DiskReport> {
    let stats = statfs(mount)?;
    let volume = volume_info(mount).ok();
    let containers = apfs_containers().unwrap_or_default();
    let local_snapshots = local_snapshots().unwrap_or_default();
    let mut notes = vec![
        "Logical file sizes are not the same as reclaimable APFS space.".into(),
        "APFS clones, compression, sparse files and snapshots can make actual reclaimed space lower.".into(),
        "Purge does not delete system or update snapshots.".into(),
    ];
    if !local_snapshots.is_empty() {
        notes.push(format!(
            "{} local snapshot(s) detected. They are informational and are never deleted by Purge.",
            local_snapshots.len()
        ));
    }
    Ok(DiskReport {
        stats,
        volume,
        containers,
        local_snapshots,
        notes,
    })
}

pub fn volume_info(mount: &Path) -> Result<VolumeInfo> {
    let mount_arg = mount.to_string_lossy();
    let output = run_capture(
        "diskutil",
        &["info", "-plist", &mount_arg],
        Duration::from_secs(5),
        true,
    )?;
    if !output.success {
        return Err(PurgeError::ExternalTool {
            tool: "diskutil".into(),
            message: output.summary(),
        });
    }
    let value = Value::from_reader(std::io::Cursor::new(output.stdout.as_bytes()))
        .map_err(|error| PurgeError::Message(format!("cannot parse diskutil plist: {error}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| PurgeError::Message("diskutil did not return a dictionary".into()))?;
    Ok(VolumeInfo {
        mount_point: dict_string(dict, "MountPoint").unwrap_or_else(|| mount.display().to_string()),
        volume_name: dict_string(dict, "VolumeName"),
        device_node: dict_string(dict, "DeviceNode"),
        filesystem: dict_string(dict, "FilesystemUserVisibleName")
            .or_else(|| dict_string(dict, "FilesystemName"))
            .unwrap_or_else(|| "unknown".into()),
        filevault: dict_bool(dict, "FileVault"),
        writable: dict_bool(dict, "Writable"),
        apfs_container_free: dict_u64(dict, "APFSContainerFree"),
        apfs_container_reference: dict_string(dict, "APFSContainerReference"),
        snapshot: dict_string(dict, "APFSSnapshotName"),
        sealed: dict_string(dict, "Sealed"),
    })
}

pub fn apfs_containers() -> Result<Vec<ApfsContainer>> {
    let output = run_capture(
        "diskutil",
        &["apfs", "list", "-plist"],
        Duration::from_secs(8),
        true,
    )?;
    if !output.success {
        return Err(PurgeError::ExternalTool {
            tool: "diskutil apfs list".into(),
            message: output.summary(),
        });
    }
    let value = Value::from_reader(std::io::Cursor::new(output.stdout.as_bytes()))
        .map_err(|error| PurgeError::Message(format!("cannot parse APFS plist: {error}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| PurgeError::Message("diskutil apfs did not return a dictionary".into()))?;
    let mut containers = Vec::new();
    if let Some(entries) = dict.get("Containers").and_then(Value::as_array) {
        for entry in entries {
            let Some(container) = entry.as_dictionary() else {
                continue;
            };
            let mut volumes = Vec::new();
            if let Some(volume_entries) = container.get("Volumes").and_then(Value::as_array) {
                for volume_entry in volume_entries {
                    let Some(volume) = volume_entry.as_dictionary() else {
                        continue;
                    };
                    volumes.push(ApfsVolume {
                        name: dict_string(volume, "Name").unwrap_or_else(|| "Untitled".into()),
                        device: dict_string(volume, "DeviceIdentifier").unwrap_or_default(),
                        roles: volume
                            .get("Roles")
                            .and_then(Value::as_array)
                            .map(|roles| {
                                roles
                                    .iter()
                                    .filter_map(Value::as_string)
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default(),
                        capacity_in_use: dict_u64(volume, "CapacityInUse").unwrap_or(0),
                        capacity_quota: dict_u64(volume, "CapacityQuota").unwrap_or(0),
                        capacity_reserve: dict_u64(volume, "CapacityReserve").unwrap_or(0),
                        encrypted: dict_bool(volume, "Encryption").unwrap_or(false),
                    });
                }
            }
            volumes.sort_by(|left, right| right.capacity_in_use.cmp(&left.capacity_in_use));
            containers.push(ApfsContainer {
                reference: dict_string(container, "ContainerReference").unwrap_or_default(),
                capacity_ceiling: dict_u64(container, "CapacityCeiling").unwrap_or(0),
                capacity_free: dict_u64(container, "CapacityFree").unwrap_or(0),
                volumes,
            });
        }
    }
    containers.sort_by(|left, right| right.capacity_ceiling.cmp(&left.capacity_ceiling));
    Ok(containers)
}

pub fn local_snapshots() -> Result<Vec<String>> {
    let output = run_capture(
        "tmutil",
        &["listlocalsnapshots", "/"],
        Duration::from_secs(5),
        true,
    )?;
    if !output.success {
        return Err(PurgeError::ExternalTool {
            tool: "tmutil".into(),
            message: output.summary(),
        });
    }
    Ok(output
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("Snapshots for")
                && !line.starts_with("No local snapshots")
        })
        .map(ToString::to_string)
        .collect())
}

fn dict_string(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key).and_then(Value::as_string).map(ToString::to_string)
}

fn dict_u64(dict: &plist::Dictionary, key: &str) -> Option<u64> {
    dict.get(key).and_then(Value::as_unsigned_integer)
}

fn dict_bool(dict: &plist::Dictionary, key: &str) -> Option<bool> {
    dict.get(key).and_then(Value::as_boolean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_current_volume() {
        let info = volume_info(Path::new("/"));
        assert!(info.is_ok());
    }
}
