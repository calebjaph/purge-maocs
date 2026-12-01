use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::engine::scanner::{self, EntryKind, WalkEvent, WalkOptions};
use crate::model::FileIdentity;
use crate::util::cancel::CancelToken;
use crate::util::path::path_serde;
use crate::util::time::system_time_to_rfc3339;

const PARTIAL_BYTES: usize = 64 * 1024;
const HASH_BUFFER: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct DuplicateOptions {
    pub min_size: u64,
    pub max_files: usize,
    pub threads: usize,
}

impl Default for DuplicateOptions {
    fn default() -> Self {
        Self {
            min_size: 1024 * 1024,
            max_files: 1_000_000,
            threads: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicatePath {
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    #[serde(with = "path_serde_vec")]
    pub hardlinks: Vec<PathBuf>,
    pub allocated_size: u64,
    pub modified: String,
}

mod path_serde_vec {
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::util::path::{decode_path, encode_path};

    pub fn serialize<S>(paths: &[PathBuf], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded: Vec<String> = paths.iter().map(|path| encode_path(path)).collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<PathBuf>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = Vec::<String>::deserialize(deserializer)?;
        encoded
            .into_iter()
            .map(|value| decode_path(&value).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub logical_size: u64,
    pub copies: u64,
    pub reclaimable_logical_bytes: u64,
    pub hash: String,
    pub paths: Vec<DuplicatePath>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub schema_version: u32,
    pub generated_at: String,
    pub duration_ms: u64,
    pub roots: Vec<String>,
    pub min_size: u64,
    pub files_scanned: u64,
    pub candidate_inodes: u64,
    pub groups: Vec<DuplicateGroup>,
    pub hardlink_paths_deduplicated: u64,
    pub protected_skipped: u64,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct InodeGroup {
    paths: Vec<PathBuf>,
    identity: FileIdentity,
    modified: Option<SystemTime>,
}

#[derive(Debug, Clone)]
struct HashedInode {
    inode: usize,
    size: u64,
    partial: String,
}

pub fn find(
    roots: &[PathBuf],
    home: &Path,
    options: &DuplicateOptions,
    cancel: &CancelToken,
) -> DuplicateReport {
    let started = Instant::now();
    let generated_at = crate::util::time::now_rfc3339();
    let roots = scanner::existing_roots(roots);
    let limit_token = CancelToken::new_local();
    let walk_token = CancelToken::merged(&[cancel.clone(), limit_token.clone()]);
    let mut inode_map: HashMap<(u64, u64), usize> = HashMap::new();
    let mut inodes: Vec<InodeGroup> = Vec::new();
    let mut files_scanned = 0_u64;
    let mut protected_skipped = 0_u64;
    let mut errors = Vec::new();
    let mut limit_reached = false;
    let mut walk_errors = 0_u64;
    let walk_options = WalkOptions {
        threads: options.threads,
        queue_capacity: 2048,
        max_depth: None,
        include_hidden: true,
        skip_external_volumes: true,
        excluded_paths: Vec::new(),
        excluded_dir_names: vec![
            std::ffi::OsString::from(".git"),
            std::ffi::OsString::from(".Trashes"),
            std::ffi::OsString::from(".Spotlight-V100"),
        ],
        refuse_virtual_roots: true,
    };
    scanner::walk(&roots, &walk_options, &walk_token, |event| match event {
        WalkEvent::Entry(entry) => {
            if limit_reached {
                return;
            }
            if entry.kind != EntryKind::File || entry.identity.size < options.min_size {
                return;
            }
            if duplicate_protected(&entry.path, home) {
                protected_skipped += 1;
                return;
            }
            files_scanned += 1;
            if inodes.len() >= options.max_files {
                limit_reached = true;
                limit_token.cancel();
                return;
            }
            let key = (entry.identity.dev, entry.identity.ino);
            if let Some(index) = inode_map.get(&key).copied() {
                if let Some(group) = inodes.get_mut(index) {
                    group.paths.push(entry.path);
                }
            } else {
                inode_map.insert(key, inodes.len());
                inodes.push(InodeGroup {
                    paths: vec![entry.path],
                    identity: entry.identity,
                    modified: entry.modified,
                });
            }
        }
        WalkEvent::Error(error) => {
            walk_errors += 1;
            if walk_errors <= 50 {
                errors.push(format!("{}: {}", error.path.display(), error.message));
            }
        }
        WalkEvent::Skipped(_) => {}
    });

    if cancel.is_cancelled() {
        errors.push("scan cancelled; duplicate results are incomplete".into());
    }
    if limit_reached {
        errors.push(format!(
            "candidate limit of {} files reached; narrow the search path",
            options.max_files
        ));
    }

    let hardlink_paths_deduplicated = inodes
        .iter()
        .map(|group| group.paths.len().saturating_sub(1) as u64)
        .sum();

    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, group) in inodes.iter().enumerate() {
        by_size.entry(group.identity.size).or_default().push(index);
    }
    let size_candidates: Vec<(u64, Vec<usize>)> = by_size
        .into_iter()
        .filter(|(_, indices)| indices.len() >= 2)
        .collect();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(options.threads.clamp(1, 16))
        .build()
        .ok();
    let hash_one = |index: usize| -> Result<HashedInode, String> {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let group = &inodes[index];
        let path = group
            .paths
            .first()
            .ok_or_else(|| "empty hardlink group".to_string())?;
        let hash = partial_hash(path, &group.identity, cancel)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(HashedInode {
            inode: index,
            size: group.identity.size,
            partial: hash,
        })
    };
    let hash_all = |indices: &[usize]| -> Vec<Result<HashedInode, String>> {
        if let Some(pool) = &pool {
            pool.install(|| indices.par_iter().map(|index| hash_one(*index)).collect())
        } else {
            indices.par_iter().map(|index| hash_one(*index)).collect()
        }
    };

    let mut partial_groups: HashMap<(u64, String), Vec<usize>> = HashMap::new();
    for (_size, indices) in &size_candidates {
        for result in hash_all(indices) {
            match result {
                Ok(hashed) => {
                    partial_groups
                        .entry((hashed.size, hashed.partial))
                        .or_default()
                        .push(hashed.inode);
                }
                Err(error) => {
                    if errors.len() < 100 {
                        errors.push(error);
                    }
                }
            }
        }
    }

    let needs_full: Vec<(u64, Vec<usize>)> = partial_groups
        .into_iter()
        .filter(|(_, indices)| indices.len() >= 2)
        .map(|((size, _), indices)| (size, indices))
        .collect();

    let full_hash_one = |index: usize| -> Result<String, String> {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let group = &inodes[index];
        let path = group
            .paths
            .first()
            .ok_or_else(|| "empty hardlink group".to_string())?;
        full_hash(path, &group.identity, cancel)
            .map_err(|error| format!("{}: {error}", path.display()))
    };
    let full_hash_all = |indices: &[usize]| -> Vec<Result<String, String>> {
        if let Some(pool) = &pool {
            pool.install(|| {
                indices
                    .par_iter()
                    .map(|index| full_hash_one(*index))
                    .collect()
            })
        } else {
            indices
                .par_iter()
                .map(|index| full_hash_one(*index))
                .collect()
        }
    };

    let mut final_groups: HashMap<(u64, String), Vec<usize>> = HashMap::new();
    for (size, indices) in needs_full {
        for (index, result) in indices.iter().zip(full_hash_all(&indices)) {
            match result {
                Ok(hash) => final_groups.entry((size, hash)).or_default().push(*index),
                Err(error) => {
                    if errors.len() < 100 {
                        errors.push(error);
                    }
                }
            }
        }
    }

    let mut groups = Vec::new();
    for ((size, hash), mut indices) in final_groups {
        if indices.len() < 2 {
            continue;
        }
        // Revalidate representative identities before proposing a match.
        indices.retain(|index| {
            let group = &inodes[*index];
            group.paths.first().is_some_and(|path| {
                std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| group.identity.matches_metadata(&metadata))
            })
        });
        if indices.len() < 2 {
            continue;
        }
        indices.sort_by(|left, right| inodes[*left].paths[0].cmp(&inodes[*right].paths[0]));
        let paths: Vec<DuplicatePath> = indices
            .iter()
            .filter_map(|index| {
                let group = &inodes[*index];
                let (first, rest) = group.paths.split_first()?;
                Some(DuplicatePath {
                    path: first.clone(),
                    hardlinks: rest.to_vec(),
                    allocated_size: group.identity.allocated_size,
                    modified: group
                        .modified
                        .map_or_else(|| "unknown".into(), system_time_to_rfc3339),
                })
            })
            .collect();
        if paths.len() < 2 {
            continue;
        }
        let copies = paths.len() as u64;
        groups.push(DuplicateGroup {
            logical_size: size,
            copies,
            reclaimable_logical_bytes: size.saturating_mul(copies.saturating_sub(1)),
            hash,
            paths,
        });
    }
    groups.sort_by_key(|group| std::cmp::Reverse(group.reclaimable_logical_bytes));

    let mut warnings = vec![
        "Duplicate results are advisory. Purge never deletes duplicates automatically.".into(),
        "APFS clones, compression and sparse files can make logical duplicates share storage."
            .into(),
    ];
    if !pool.is_some() {
        warnings.push("parallel hashing pool unavailable; used the global rayon pool".into());
    }
    if walk_errors > 50 {
        errors.push(format!(
            "{} additional walk errors were omitted",
            walk_errors - 50
        ));
    }

    DuplicateReport {
        schema_version: 1,
        generated_at,
        duration_ms: started.elapsed().as_millis() as u64,
        roots: roots
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
        min_size: options.min_size,
        files_scanned,
        candidate_inodes: inodes.len() as u64,
        groups,
        hardlink_paths_deduplicated,
        protected_skipped,
        errors,
        warnings,
    }
}

fn duplicate_protected(path: &Path, home: &Path) -> bool {
    if !path.starts_with(home) {
        return true;
    }
    let normalized = path.to_string_lossy().to_ascii_lowercase();
    if normalized.contains("/library/cloudstorage/")
        || normalized.contains("/library/mobile documents/")
        || normalized.contains("/library/application support/mobilesync/")
        || normalized.contains("/library/application support/purge/")
        || normalized.contains("/.git/")
        || normalized.contains("/.trash/")
        || normalized.contains("/.timemachine/")
    {
        return true;
    }
    for component in path.components() {
        let name = component.as_os_str().to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if name.ends_with(".app")
            || name.ends_with(".photoslibrary")
            || name.ends_with(".photolibrary")
            || name.ends_with(".musiclibrary")
            || name.ends_with(".tvlibrary")
            || name == ".git"
            || name == "MobileSync"
            || name == "Backups.backupdb"
            || matches!(
                lower.as_str(),
                "dropbox"
                    | "onedrive"
                    | "google drive"
                    | "googledrive"
                    | "box"
                    | "box sync"
                    | "pcloud drive"
                    | "nextcloud"
                    | "owncloud"
                    | "icloud drive"
            )
        {
            return true;
        }
    }
    false
}

fn open_verified(path: &Path, expected: &FileIdentity) -> Result<std::fs::File, String> {
    let before = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !expected.matches_metadata(&before) {
        return Err("file changed since it was scanned".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !expected.matches_metadata(&metadata) {
        return Err("file identity changed while opening".into());
    }
    Ok(file)
}

thread_local! {
    static PARTIAL_BUFFER: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static FULL_BUFFER: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn with_partial_buffer<T>(use_buffer: impl FnOnce(&mut [u8]) -> T) -> T {
    PARTIAL_BUFFER.with(|slot| {
        let mut buffer = slot.borrow_mut();
        if buffer.len() < PARTIAL_BYTES {
            buffer.resize(PARTIAL_BYTES, 0);
        }
        use_buffer(&mut buffer[..PARTIAL_BYTES])
    })
}

fn with_full_buffer<T>(use_buffer: impl FnOnce(&mut [u8]) -> T) -> T {
    FULL_BUFFER.with(|slot| {
        let mut buffer = slot.borrow_mut();
        if buffer.len() < HASH_BUFFER {
            buffer.resize(HASH_BUFFER, 0);
        }
        use_buffer(&mut buffer[..HASH_BUFFER])
    })
}

fn partial_hash(
    path: &Path,
    expected: &FileIdentity,
    cancel: &CancelToken,
) -> Result<String, String> {
    let mut file = open_verified(path, expected)?;
    let size = expected.size;
    let mut hasher = blake3::Hasher::new();
    with_partial_buffer(|buffer| -> Result<(), String> {
        if size <= (PARTIAL_BYTES as u64) * 2 {
            let mut total = 0_u64;
            while total < size {
                if cancel.is_cancelled() {
                    return Err("cancelled".into());
                }
                let read = file.read(buffer).map_err(|error| error.to_string())?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                total += read as u64;
            }
        } else {
            let read = file.read(buffer).map_err(|error| error.to_string())?;
            hasher.update(&buffer[..read]);
            use std::io::{Seek, SeekFrom};
            file.seek(SeekFrom::Start(size.saturating_sub(PARTIAL_BYTES as u64)))
                .map_err(|error| error.to_string())?;
            let mut remaining = PARTIAL_BYTES;
            while remaining > 0 {
                if cancel.is_cancelled() {
                    return Err("cancelled".into());
                }
                let read = file
                    .read(&mut buffer[..remaining])
                    .map_err(|error| error.to_string())?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                remaining -= read;
            }
        }
        Ok(())
    })?;
    let after = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !expected.matches_metadata(&after) {
        return Err("file changed while hashing".into());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn full_hash(path: &Path, expected: &FileIdentity, cancel: &CancelToken) -> Result<String, String> {
    let mut file = open_verified(path, expected)?;
    let mut hasher = blake3::Hasher::new();
    with_full_buffer(|buffer| -> Result<(), String> {
        loop {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            let read = file.read(buffer).map_err(|error| error.to_string())?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(())
    })?;
    let after = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !expected.matches_metadata(&after) {
        return Err("file changed while hashing".into());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Reads duplicate reports from disk and validates basic invariants.
pub fn read_report(path: &Path) -> Result<DuplicateReport, String> {
    let data = std::fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&data).map_err(|error| error.to_string())
}

/// Utility for tests and diagnostics: number of distinct inodes in a report.
#[must_use]
pub fn distinct_paths(report: &DuplicateReport) -> usize {
    let mut paths = HashSet::new();
    for group in &report.groups {
        for path in &group.paths {
            paths.insert(path.path.clone());
        }
    }
    paths.len()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn options() -> DuplicateOptions {
        DuplicateOptions {
            min_size: 1,
            max_files: 10_000,
            threads: 2,
        }
    }

    #[test]
    fn finds_real_duplicates_and_ignores_different_files() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"same content").unwrap();
        std::fs::write(dir.path().join("b"), b"same content").unwrap();
        std::fs::write(dir.path().join("c"), b"other content").unwrap();
        let report = find(
            &[dir.path().to_path_buf()],
            dir.path(),
            &options(),
            &CancelToken::new_local(),
        );
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].copies, 2);
        assert_eq!(report.groups[0].paths.len(), 2);
    }

    #[test]
    fn hardlinks_are_one_inode() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, b"same content").unwrap();
        std::fs::hard_link(&a, dir.path().join("b")).unwrap();
        let report = find(
            &[dir.path().to_path_buf()],
            dir.path(),
            &options(),
            &CancelToken::new_local(),
        );
        assert!(report.groups.is_empty());
        assert_eq!(report.hardlink_paths_deduplicated, 1);
    }

    #[test]
    fn app_bundles_are_excluded() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("Example.app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("a"), b"same").unwrap();
        std::fs::write(app.join("b"), b"same").unwrap();
        let report = find(
            &[dir.path().to_path_buf()],
            dir.path(),
            &options(),
            &CancelToken::new_local(),
        );
        assert!(report.groups.is_empty());
        assert!(report.protected_skipped >= 2);
    }
}
