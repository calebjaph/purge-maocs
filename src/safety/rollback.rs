use std::path::{Path, PathBuf};

use crate::error::{PurgeError, Result};

/// A single atomic rename that can be rolled back if a later step fails.
///
/// Rename is used instead of copy/delete so a crash never leaves a partially
/// copied user file. Cross-device moves are refused by the caller.
pub struct MoveTransaction {
    from: PathBuf,
    to: PathBuf,
    committed: bool,
}

impl MoveTransaction {
    pub fn rename(from: &Path, to: &Path) -> Result<Self> {
        if to.exists() {
            return Err(PurgeError::Safety(format!(
                "destination already exists: {}",
                to.display()
            )));
        }
        std::fs::rename(from, to).map_err(|error| {
            if error.raw_os_error() == Some(libc::EXDEV) {
                PurgeError::Safety(format!(
                    "cannot move {} across filesystems; configure quarantine on the same volume",
                    from.display()
                ))
            } else {
                PurgeError::io(from, error)
            }
        })?;
        Ok(Self {
            from: from.to_path_buf(),
            to: to.to_path_buf(),
            committed: false,
        })
    }

    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.to
    }

    pub fn commit(mut self) {
        self.committed = true;
    }

    pub fn rollback(mut self) -> Result<()> {
        self.committed = true;
        if !self.to.exists() {
            return Ok(());
        }
        if self.from.exists() {
            return Err(PurgeError::Safety(format!(
                "cannot roll back {}: original path exists",
                self.from.display()
            )));
        }
        std::fs::rename(&self.to, &self.from).map_err(|error| PurgeError::io(&self.to, error))?;
        Ok(())
    }
}

impl Drop for MoveTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::rename(&self.to, &self.from);
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn rolls_back_uncommitted_move() {
        let dir = tempdir().unwrap();
        let from = dir.path().join("a");
        let to = dir.path().join("b");
        std::fs::write(&from, b"payload").unwrap();
        {
            let _transaction = MoveTransaction::rename(&from, &to).unwrap();
        }
        assert!(from.exists());
        assert!(!to.exists());
    }

    #[test]
    fn committed_move_stays() {
        let dir = tempdir().unwrap();
        let from = dir.path().join("a");
        let to = dir.path().join("b");
        std::fs::write(&from, b"payload").unwrap();
        MoveTransaction::rename(&from, &to).unwrap().commit();
        assert!(!from.exists());
        assert_eq!(std::fs::read(to).unwrap(), b"payload");
    }
}
