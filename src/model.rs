use std::os::unix::fs::MetadataExt;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::util::time::mtime_nanos;

/// Risk levels are ordered. Anything above REVIEW is never selected by a
/// default cleanup plan.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Safe,
    Review,
    High,
    Protected,
}

impl RiskLevel {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Safe => "SAFE",
            Self::Review => "REVIEW",
            Self::High => "HIGH",
            Self::Protected => "PROTECTED",
        }
    }

    #[must_use]
    pub const fn is_cleanable(self) -> bool {
        matches!(self, Self::Safe | Self::Review)
    }
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum CleanTarget {
    All,
    System,
    Caches,
    Logs,
    Temporary,
    Xcode,
    Docker,
    Homebrew,
    Node,
    Python,
    Rust,
    Gradle,
    Browsers,
    Leftovers,
    Other,
}

impl CleanTarget {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::System => "system",
            Self::Caches => "caches",
            Self::Logs => "logs",
            Self::Temporary => "temporary",
            Self::Xcode => "xcode",
            Self::Docker => "docker",
            Self::Homebrew => "homebrew",
            Self::Node => "node",
            Self::Python => "python",
            Self::Rust => "rust",
            Self::Gradle => "gradle",
            Self::Browsers => "browsers",
            Self::Leftovers => "leftovers",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub const fn is_external(self) -> bool {
        matches!(self, Self::Docker | Self::Homebrew)
    }

    #[must_use]
    pub fn matches(self, candidate: Self) -> bool {
        match self {
            Self::All => true,
            Self::System => matches!(
                candidate,
                Self::Caches | Self::Logs | Self::Temporary | Self::System
            ),
            _ => self == candidate,
        }
    }
}

impl std::fmt::Display for CleanTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Caches,
    Logs,
    Temporary,
    Developer,
    BrowserCaches,
    ApplicationLeftovers,
    LargeFiles,
    Duplicates,
}

impl Category {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Caches => "Caches",
            Self::Logs => "Logs",
            Self::Temporary => "Temporary",
            Self::Developer => "Developer",
            Self::BrowserCaches => "Browser caches",
            Self::ApplicationLeftovers => "App leftovers",
            Self::LargeFiles => "Large files",
            Self::Duplicates => "Duplicates",
        }
    }
}

impl std::fmt::Display for Category {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Stable identity used to detect TOCTOU changes between planning and action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub allocated_size: u64,
    pub mtime_ns: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub is_dir: bool,
}

impl FileIdentity {
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            allocated_size: metadata.blocks().saturating_mul(512),
            mtime_ns: mtime_nanos(metadata),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            nlink: metadata.nlink(),
            is_dir: metadata.is_dir(),
        }
    }

    /// Timestamps and size are checked as well as inode identity because some
    /// filesystems can reuse inode numbers quickly.
    #[must_use]
    pub fn matches_metadata(&self, metadata: &std::fs::Metadata) -> bool {
        self.dev == metadata.dev()
            && self.ino == metadata.ino()
            && self.size == metadata.size()
            && self.mtime_ns == mtime_nanos(metadata)
            && self.mode == metadata.mode()
            && self.is_dir == metadata.is_dir()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_ordering() {
        assert!(RiskLevel::Safe < RiskLevel::Review);
        assert!(RiskLevel::Review < RiskLevel::High);
        assert!(RiskLevel::High < RiskLevel::Protected);
    }

    #[test]
    fn target_aliases() {
        assert!(CleanTarget::System.matches(CleanTarget::Caches));
        assert!(CleanTarget::System.matches(CleanTarget::Logs));
        assert!(!CleanTarget::System.matches(CleanTarget::Xcode));
    }
}
