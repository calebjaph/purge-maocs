use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::util::path::path_serde;
use crate::util::time::{age_days, system_time_to_rfc3339};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadFinding {
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub size: u64,
    pub modified: String,
    pub age_days: u64,
    pub kind: DownloadKind,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadKind {
    Incomplete,
    Installer,
}

#[must_use]
pub fn is_incomplete_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".download",
        ".crdownload",
        ".part",
        ".partial",
        ".opdownload",
        ".aria2",
        ".!ut",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

#[must_use]
pub fn is_installer_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".dmg") || lower.ends_with(".pkg")
}

/// Read-only detection of abandoned downloads. Nothing here is auto-cleanable:
/// Downloads is a protected personal-data location for destructive policy.
pub fn find(downloads: &Path, min_age_days: u64) -> Vec<DownloadFinding> {
    let mut findings = Vec::new();
    collect(downloads, min_age_days, 0, &mut findings);
    findings.sort_by_key(|left| std::cmp::Reverse(left.size));
    findings
}

fn collect(dir: &Path, min_age_days: u64, depth: usize, findings: &mut Vec<DownloadFinding>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect(&path, min_age_days, depth + 1, findings);
            continue;
        }
        let Some(name) = path.file_name().map(|name| name.to_string_lossy()) else {
            continue;
        };
        let kind = if is_incomplete_name(&name) {
            Some(DownloadKind::Incomplete)
        } else if is_installer_name(&name) {
            Some(DownloadKind::Installer)
        } else {
            None
        };
        let Some(kind) = kind else {
            continue;
        };
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let age = age_days(modified);
        if age < min_age_days {
            continue;
        }
        findings.push(DownloadFinding {
            path,
            size: metadata.len(),
            modified: system_time_to_rfc3339(modified),
            age_days: age,
            kind,
        });
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn finds_old_incomplete_and_installers() {
        let dir = tempdir().unwrap();
        let incomplete = dir.path().join("movie.mp4.download");
        let installer = dir.path().join("tool.dmg");
        let normal = dir.path().join("notes.txt");
        std::fs::write(&incomplete, b"partial").unwrap();
        std::fs::write(&installer, b"dmg").unwrap();
        std::fs::write(&normal, b"keep").unwrap();
        for path in [&incomplete, &installer] {
            let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            file.set_times(
                std::fs::FileTimes::new()
                    .set_modified(SystemTime::now() - std::time::Duration::from_secs(100 * 86_400)),
            )
            .unwrap();
        }
        let findings = find(dir.path(), 30);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| matches!(finding.kind, DownloadKind::Incomplete))
        );
    }
}
