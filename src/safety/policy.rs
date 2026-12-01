use std::path::{Component, Path, PathBuf};

use crate::config::Config;
use crate::error::{PurgeError, Result};
use crate::safety::protected_paths::{is_git_worktree, protection_reason};
use crate::util::path::{has_symlink_component, normalize_lexically};

#[derive(Debug, Clone)]
pub struct ValidatedPath {
    pub lexical: PathBuf,
    pub canonical: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    pub home: PathBuf,
    pub excluded: Vec<PathBuf>,
}

impl SafetyPolicy {
    #[must_use]
    pub fn new(home: PathBuf, config: &Config) -> Self {
        let excluded = config.excluded_paths(&home);
        Self { home, excluded }
    }

    /// Validates a destructive target against built-in protections and an
    /// explicit allowlist of cleaning roots.
    pub fn validate_clean_target(
        &self,
        path: &Path,
        allowed_roots: &[PathBuf],
    ) -> Result<ValidatedPath> {
        self.validate_common(path)?;
        if !allowed_roots.is_empty()
            && !allowed_roots
                .iter()
                .any(|root| path == root || path.starts_with(root))
        {
            return Err(PurgeError::Safety(format!(
                "{} is outside every allowlisted cleaning root",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path).map_err(|error| {
            PurgeError::Safety(format!(
                "cannot establish real identity for {}: {error}",
                path.display()
            ))
        })?;
        let mut matched_root = false;
        for root in allowed_roots {
            if let Ok(canonical_root) = std::fs::canonicalize(root)
                && canonical.starts_with(&canonical_root)
            {
                matched_root = true;
                if has_symlink_component(path, root).map_err(|error| {
                    PurgeError::Safety(format!(
                        "cannot inspect path components for {}: {error}",
                        path.display()
                    ))
                })? {
                    return Err(PurgeError::Safety(format!(
                        "symbolic link in cleaning path is not permitted: {}",
                        path.display()
                    )));
                }
                break;
            }
        }
        if !matched_root {
            return Err(PurgeError::Safety(format!(
                "{} resolves outside the allowlisted cleaning roots",
                path.display()
            )));
        }
        if let Some(reason) = protection_reason(&canonical, &self.home) {
            return Err(PurgeError::Safety(reason));
        }
        if is_git_worktree(path) {
            return Err(PurgeError::Safety(format!(
                "refusing to remove a Git working tree root: {}",
                path.display()
            )));
        }
        if let Some(reason) = self.exclusion_reason(path) {
            return Err(PurgeError::Safety(reason));
        }
        Ok(ValidatedPath {
            lexical: path.to_path_buf(),
            canonical,
        })
    }

    /// Restore destinations may be outside cleaning roots, but must remain in
    /// the user's home and must never target protected content or overwrite.
    pub fn validate_restore_destination(&self, path: &Path) -> Result<PathBuf> {
        self.validate_nonexistent_common(path)?;
        let normalized = normalize_lexically(path);
        if !normalized.starts_with(&self.home) || normalized == self.home {
            return Err(PurgeError::Safety(format!(
                "restore destination must be inside the user's home: {}",
                path.display()
            )));
        }
        if let Some(reason) = protection_reason(&normalized, &self.home) {
            return Err(PurgeError::Safety(reason));
        }
        if normalized.exists() {
            return Err(PurgeError::Safety(format!(
                "refusing to overwrite existing path: {}",
                normalized.display()
            )));
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| PurgeError::Safety("restore destination has no parent".into()))?;
        if !parent.is_dir() {
            return Err(PurgeError::Safety(format!(
                "restore parent directory does not exist: {}",
                parent.display()
            )));
        }
        if has_symlink_component(parent, &self.home).map_err(|error| {
            PurgeError::Safety(format!("cannot inspect restore parent: {error}"))
        })? {
            return Err(PurgeError::Safety(format!(
                "symbolic link in restore parent path: {}",
                parent.display()
            )));
        }
        if let Some(reason) = self.exclusion_reason(&normalized) {
            return Err(PurgeError::Safety(reason));
        }
        Ok(normalized)
    }

    /// Restoring to the exact recorded original may lie outside the home
    /// (for example a user-writable system cache). It still cannot touch a
    /// protected location or overwrite.
    pub fn validate_restore_original(&self, path: &Path) -> Result<PathBuf> {
        self.validate_nonexistent_common(path)?;
        let normalized = normalize_lexically(path);
        if let Some(reason) = protection_reason(&normalized, &self.home) {
            return Err(PurgeError::Safety(reason));
        }
        if normalized.exists() {
            return Err(PurgeError::Safety(format!(
                "refusing to overwrite existing path: {}",
                normalized.display()
            )));
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| PurgeError::Safety("restore destination has no parent".into()))?;
        if !parent.is_dir() {
            return Err(PurgeError::Safety(format!(
                "restore parent directory does not exist: {}",
                parent.display()
            )));
        }
        if has_symlink_component(parent, Path::new("/")).map_err(|error| {
            PurgeError::Safety(format!("cannot inspect restore parent: {error}"))
        })? {
            return Err(PurgeError::Safety(format!(
                "symbolic link in restore parent path: {}",
                parent.display()
            )));
        }
        if let Some(reason) = self.exclusion_reason(&normalized) {
            return Err(PurgeError::Safety(reason));
        }
        Ok(normalized)
    }

    fn validate_nonexistent_common(&self, path: &Path) -> Result<()> {
        if !path.is_absolute() {
            return Err(PurgeError::Safety(format!(
                "path is not absolute: {}",
                path.display()
            )));
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(PurgeError::Safety(format!(
                "path traversal is not permitted: {}",
                path.display()
            )));
        }
        if crate::util::path::path_bytes(path).contains(&0) {
            return Err(PurgeError::Safety("path contains a NUL byte".into()));
        }
        if let Some(reason) = protection_reason(&normalize_lexically(path), &self.home) {
            return Err(PurgeError::Safety(reason));
        }
        Ok(())
    }

    fn validate_common(&self, path: &Path) -> Result<()> {
        self.validate_nonexistent_common(path)?;
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            PurgeError::Safety(format!("cannot inspect {}: {error}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(PurgeError::Safety(format!(
                "symbolic links are never cleaned directly: {}",
                path.display()
            )));
        }
        Ok(())
    }

    fn exclusion_reason(&self, path: &Path) -> Option<String> {
        for excluded in &self.excluded {
            if path == excluded || path.starts_with(excluded) {
                return Some(format!(
                    "path is excluded by configuration: {}",
                    excluded.display()
                ));
            }
            if excluded.starts_with(path) {
                return Some(format!(
                    "path contains an excluded path and cannot be removed wholesale: {}",
                    excluded.display()
                ));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("purge-policy-test-")
            .tempdir_in("/private/tmp")
            .expect("create test directory under /private/tmp")
    }

    fn policy(home: &Path) -> SafetyPolicy {
        SafetyPolicy::new(home.to_path_buf(), &Config::default())
    }

    #[test]
    fn rejects_parent_components_and_protected_paths() {
        let dir = tempdir();
        let home = dir.path();
        let policy = policy(home);
        let allowed = vec![home.join("Library/Caches")];
        assert!(
            policy
                .validate_clean_target(&home.join("Library/Caches/../Documents/x"), &allowed)
                .is_err()
        );
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        std::fs::write(home.join("Documents/keep"), b"keep").unwrap();
        assert!(
            policy
                .validate_clean_target(&home.join("Documents/keep"), &allowed)
                .is_err()
        );
    }

    #[test]
    fn rejects_symlink_candidate() {
        let dir = tempdir();
        let home = dir.path();
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        std::fs::write(home.join("target"), b"x").unwrap();
        std::os::unix::fs::symlink(home.join("target"), home.join("Library/Caches/link")).unwrap();
        let policy = policy(home);
        let allowed = vec![home.join("Library/Caches")];
        assert!(
            policy
                .validate_clean_target(&home.join("Library/Caches/link"), &allowed)
                .is_err()
        );
    }

    #[test]
    fn restore_original_may_lie_outside_home() {
        let home_dir = tempdir();
        let external = tempdir();
        let target = external.path().join("restored-cache");
        std::fs::write(&target, b"x").unwrap();
        std::fs::remove_file(&target).unwrap();
        let policy = policy(home_dir.path());
        assert!(policy.validate_restore_original(&target).is_ok());
    }

    #[test]
    fn accepts_real_cache_file() {
        let dir = tempdir();
        let home = dir.path();
        std::fs::create_dir_all(home.join("Library/Caches/com.example")).unwrap();
        let file = home.join("Library/Caches/com.example/cache.bin");
        std::fs::write(&file, b"cache").unwrap();
        let policy = policy(home);
        let allowed = vec![home.join("Library/Caches")];
        assert!(policy.validate_clean_target(&file, &allowed).is_ok());
    }
}
