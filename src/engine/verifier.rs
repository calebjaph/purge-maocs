use std::path::PathBuf;
use std::time::Duration;

use crate::config::Config;
use crate::engine::classifier::Candidate;
use crate::error::{PurgeError, Result};
use crate::platform::macos::processes::open_files_under;
use crate::safety::policy::SafetyPolicy;

#[derive(Debug, Clone, Default)]
pub struct Verification {
    pub open_file_check: Option<String>,
}

/// Revalidates a candidate immediately before acting on it.
pub fn verify(
    candidate: &Candidate,
    policy: &SafetyPolicy,
    config: &Config,
    allowed_roots: &[PathBuf],
    check_open_files: bool,
) -> Result<Verification> {
    policy.validate_clean_target(&candidate.path, allowed_roots)?;
    let metadata = std::fs::symlink_metadata(&candidate.path)
        .map_err(|error| PurgeError::io(&candidate.path, error))?;
    if metadata.file_type().is_symlink() {
        return Err(PurgeError::Safety(format!(
            "candidate became a symbolic link: {}",
            candidate.path.display()
        )));
    }
    if !candidate.identity.matches_metadata(&metadata) {
        return Err(PurgeError::StaleIdentity(
            candidate.path.display().to_string(),
        ));
    }
    if check_open_files && config.safety.protect_active_applications {
        let timeout = if candidate.path.is_dir() {
            Duration::from_secs(20)
        } else {
            Duration::from_secs(4)
        };
        let status = open_files_under(&candidate.path, timeout);
        if status.is_open {
            return Err(PurgeError::Safety(format!(
                "open file(s) detected ({}); close the owning process and rescan",
                status.processes.join(", ")
            )));
        }
        if !status.checked {
            return Err(PurgeError::Safety(format!(
                "could not verify that no process has this path open: {}",
                status.note.unwrap_or_else(|| "unknown lsof failure".into())
            )));
        }
    }
    Ok(Verification {
        open_file_check: check_open_files.then(|| "lsof clear".to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, CleanTarget, FileIdentity, RiskLevel};
    use tempfile::tempdir;

    fn candidate(path: &std::path::Path) -> Candidate {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        Candidate {
            id: "id".into(),
            path: path.to_path_buf(),
            category: Category::Caches,
            target: CleanTarget::Caches,
            module: "test".into(),
            logical_size: metadata.len(),
            allocated_size: 4096,
            last_modified: "unknown".into(),
            owner: "test".into(),
            risk_level: RiskLevel::Safe,
            confidence: 80,
            reason: "test".into(),
            rule_id: "test".into(),
            recommended_action: "test".into(),
            is_dir: false,
            item_count: 1,
            evidence: vec![],
            identity: FileIdentity::from_metadata(&metadata),
        }
    }

    #[test]
    fn rejects_replaced_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"one").unwrap();
        let candidate = candidate(&path);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"two different content").unwrap();
        let config = Config::default();
        let policy = SafetyPolicy::new(dir.path().to_path_buf(), &config);
        let result = verify(
            &candidate,
            &policy,
            &config,
            &[dir.path().to_path_buf()],
            false,
        );
        assert!(result.is_err());
    }
}
