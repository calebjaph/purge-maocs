use std::path::PathBuf;

use thiserror::Error;

/// Exit codes are part of Purge's command-line contract.
pub mod exit {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const SAFETY: u8 = 3;
    pub const PERMISSION: u8 = 4;
    pub const PARTIAL: u8 = 5;
    pub const CANCELLED: u8 = 130;
}

#[derive(Debug, Error)]
pub enum PurgeError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{0}")]
    Message(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("operation blocked by safety policy: {0}")]
    Safety(String),

    #[error("permission denied: {0}")]
    Permission(String),

    #[error("file changed since it was scanned: {0}")]
    StaleIdentity(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("database error: {0}")]
    Database(String),

    #[error("external tool {tool} failed: {message}")]
    ExternalTool { tool: String, message: String },

    #[error("feature unavailable: {0}")]
    Unavailable(String),

    #[error("quarantine item not found: {0}")]
    NotFound(String),
}

impl PurgeError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidInput(_) | Self::Config(_) => exit::USAGE,
            Self::Safety(_) => exit::SAFETY,
            Self::Permission(_) => exit::PERMISSION,
            Self::Cancelled => exit::CANCELLED,
            _ => exit::FAILURE,
        }
    }

    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, PurgeError>;

pub trait IoContext<T> {
    fn io_context(self, path: impl Into<PathBuf>) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn io_context(self, path: impl Into<PathBuf>) -> Result<T> {
        self.map_err(|source| PurgeError::io(path, source))
    }
}
