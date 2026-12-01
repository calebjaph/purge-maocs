use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use crate::error::{PurgeError, Result};

/// Encodes arbitrary Unix path bytes into a Unicode-safe token.
///
/// Paths that are valid UTF-8 are unchanged except for `%` escaping. Invalid
/// bytes are percent-encoded byte by byte, so reports never lose path fidelity.
#[must_use]
pub fn encode_path(path: &Path) -> String {
    if let Some(text) = path.to_str() {
        return text.replace('%', "%25");
    }
    let mut encoded = String::new();
    for &byte in path.as_os_str().as_bytes() {
        let safe = (0x20..=0x7e).contains(&byte) && byte != b'%';
        if safe {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Reverses [`encode_path`].
pub fn decode_path(value: &str) -> Result<PathBuf> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(PurgeError::InvalidInput(format!(
                    "invalid percent escape in path token: {value}"
                )));
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| PurgeError::InvalidInput("invalid path escape".into()))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| PurgeError::InvalidInput("invalid path escape".into()))?;
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Ok(PathBuf::from(OsString::from_vec(decoded)))
}

/// Expands `~` relative to an explicitly supplied home directory. Used by
/// commands so test homes and relocated homes behave consistently.
pub fn expand_path_in(input: &Path, home: &Path) -> Result<PathBuf> {
    let expanded = if input.as_os_str() == "~" {
        home.to_path_buf()
    } else if let Ok(stripped) = input.strip_prefix("~") {
        home.join(stripped)
    } else if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| PurgeError::io(".", e))?
            .join(input)
    };
    Ok(normalize_lexically(&expanded))
}

/// Expands `~` using the process home directory.
pub fn expand_path(input: &Path) -> Result<PathBuf> {
    let expanded = if input.as_os_str() == "~" {
        dirs::home_dir().ok_or_else(|| PurgeError::Message("home directory not found".into()))?
    } else if let Ok(stripped) = input.strip_prefix("~") {
        dirs::home_dir()
            .ok_or_else(|| PurgeError::Message("home directory not found".into()))?
            .join(stripped)
    } else if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| PurgeError::io(".", e))?
            .join(input)
    };
    Ok(normalize_lexically(&expanded))
}

/// Resolves `.` and `..` lexically. `..` never escapes the path root.
#[must_use]
pub fn normalize_lexically(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !result.pop() {
                    result.push("..");
                }
            }
            Component::Normal(part) => result.push(part),
        }
    }
    result
}

/// True when `path` is strictly below `root`.
#[must_use]
pub fn is_strictly_within(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

/// True when any component after `base` is a symbolic link.
///
/// The candidate itself is included. The base path is not inspected.
pub fn has_symlink_component(path: &Path, base: &Path) -> std::io::Result<bool> {
    let relative = path
        .strip_prefix(base)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path outside base"))?;
    let mut current = base.to_path_buf();
    for component in relative.components() {
        if let Component::Normal(part) = component {
            current.push(part);
            let metadata = std::fs::symlink_metadata(&current)?;
            if metadata.file_type().is_symlink() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Returns a display path without panicking on non-UTF-8 data.
#[must_use]
pub fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Truncates the middle of a string to a maximum character count.
#[must_use]
pub fn truncate_middle(value: &str, max_chars: usize) -> String {
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }
    if max_chars <= 3 {
        return "...".chars().take(max_chars).collect();
    }
    let keep = max_chars - 3;
    let front = keep.div_ceil(2);
    let back = keep - front;
    let prefix: String = value.chars().take(front).collect();
    let suffix: String = value.chars().skip(count - back).collect();
    format!("{prefix}...{suffix}")
}

/// Returns a filesystem-safe lossy label for display in non-path contexts.
#[must_use]
pub fn file_label(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| display(path), |name| name.to_string_lossy().into_owned())
}

/// Creates a path from raw Unix bytes.
#[must_use]
pub fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

/// Extracts raw Unix path bytes.
#[must_use]
pub fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

pub mod path_serde {
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serializer};

    use super::{decode_path, encode_path};

    #[allow(clippy::ptr_arg)]
    pub fn serialize<S>(path: &PathBuf, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_path(path))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<PathBuf, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        decode_path(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt;

    use super::*;

    #[test]
    fn path_tokens_round_trip_unicode_percent_and_invalid_bytes() {
        for path in [
            PathBuf::from("/tmp/naïve 文件"),
            PathBuf::from("/tmp/100% real"),
            PathBuf::from(OsString::from_vec(b"/tmp/bad-\xff-name".to_vec())),
        ] {
            let encoded = encode_path(&path);
            let decoded = decode_path(&encoded).unwrap();
            assert_eq!(decoded, path);
        }
    }

    #[test]
    fn lexical_normalization_blocks_escape() {
        assert_eq!(
            normalize_lexically(Path::new("/Users/a/Library/Caches/../../Documents")),
            PathBuf::from("/Users/a/Documents")
        );
    }

    #[test]
    fn truncation_is_unicode_safe() {
        assert_eq!(truncate_middle("abcdefghij", 7).chars().count(), 7);
    }
}
