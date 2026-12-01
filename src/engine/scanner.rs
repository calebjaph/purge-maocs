use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};

use crate::model::FileIdentity;
use crate::util::cancel::CancelToken;
use crate::util::path::{display, normalize_lexically};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone)]
pub struct WalkEntry {
    pub path: PathBuf,
    pub root: PathBuf,
    pub root_index: usize,
    pub depth: usize,
    pub kind: EntryKind,
    pub identity: FileIdentity,
    pub modified: Option<SystemTime>,
    /// True for a hard link whose inode was already counted from another path.
    pub duplicate_hardlink: bool,
}

impl WalkEntry {
    #[must_use]
    pub fn is_regular_file(&self) -> bool {
        self.kind == EntryKind::File
    }

    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }
}

#[derive(Debug, Clone)]
pub struct WalkError {
    pub path: PathBuf,
    pub root_index: usize,
    pub message: String,
    pub permission_denied: bool,
}

#[derive(Debug, Clone)]
pub enum SkipReason {
    Hidden,
    Excluded,
    ExternalVolume,
    MaxDepth,
    Symlink,
    RootSymlink,
}

impl SkipReason {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::Excluded => "excluded",
            Self::ExternalVolume => "external-volume",
            Self::MaxDepth => "max-depth",
            Self::Symlink => "symlink-not-followed",
            Self::RootSymlink => "root-symlink",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalkSkip {
    pub path: PathBuf,
    pub root_index: usize,
    pub reason: SkipReason,
}

#[derive(Debug, Clone)]
pub enum WalkEvent {
    Entry(WalkEntry),
    Error(WalkError),
    Skipped(WalkSkip),
}

#[derive(Debug, Clone, Default)]
pub struct WalkStats {
    pub roots: u64,
    pub files_seen: u64,
    pub files_counted: u64,
    pub directories_seen: u64,
    pub symlinks_seen: u64,
    pub other_seen: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub hardlink_duplicates: u64,
    pub hardlink_saved_bytes: u64,
    pub sparse_files: u64,
    pub errors: u64,
    pub permission_errors: u64,
    pub skipped: BTreeMap<String, u64>,
    pub cancelled: bool,
}

impl WalkStats {
    pub fn record(&mut self, event: &WalkEvent) {
        match event {
            WalkEvent::Entry(entry) => match entry.kind {
                EntryKind::File => {
                    self.files_seen += 1;
                    if entry.duplicate_hardlink {
                        self.hardlink_duplicates += 1;
                        self.hardlink_saved_bytes = self
                            .hardlink_saved_bytes
                            .saturating_add(entry.identity.allocated_size);
                    } else {
                        self.files_counted += 1;
                        self.logical_bytes = self.logical_bytes.saturating_add(entry.identity.size);
                        self.allocated_bytes = self
                            .allocated_bytes
                            .saturating_add(entry.identity.allocated_size);
                        if entry.identity.size > 0
                            && entry.identity.allocated_size.saturating_mul(2) < entry.identity.size
                        {
                            self.sparse_files += 1;
                        }
                    }
                }
                EntryKind::Directory => {
                    self.directories_seen += 1;
                    self.allocated_bytes = self
                        .allocated_bytes
                        .saturating_add(entry.identity.allocated_size);
                }
                EntryKind::Symlink => self.symlinks_seen += 1,
                EntryKind::Other => self.other_seen += 1,
            },
            WalkEvent::Error(error) => {
                self.errors += 1;
                if error.permission_denied {
                    self.permission_errors += 1;
                }
            }
            WalkEvent::Skipped(skip) => {
                *self
                    .skipped
                    .entry(skip.reason.label().to_string())
                    .or_insert(0) += 1;
            }
        }
    }

    #[must_use]
    pub fn files_total(&self) -> u64 {
        self.files_seen + self.directories_seen + self.symlinks_seen + self.other_seen
    }
}

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub threads: usize,
    pub queue_capacity: usize,
    pub max_depth: Option<usize>,
    pub include_hidden: bool,
    pub skip_external_volumes: bool,
    pub excluded_paths: Vec<PathBuf>,
    pub excluded_dir_names: Vec<OsString>,
    /// Do not visit well-known virtual and network filesystem roots, even if
    /// a caller accidentally passes them as an analysis root.
    pub refuse_virtual_roots: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            threads: 4,
            queue_capacity: 1024,
            max_depth: None,
            include_hidden: true,
            skip_external_volumes: true,
            excluded_paths: Vec::new(),
            excluded_dir_names: vec![
                OsString::from(".Spotlight-V100"),
                OsString::from(".fseventsd"),
                OsString::from(".DocumentRevisions-V100"),
                OsString::from(".TemporaryItems"),
                OsString::from(".Trashes"),
            ],
            refuse_virtual_roots: true,
        }
    }
}

#[derive(Debug, Clone)]
struct Job {
    path: PathBuf,
    root: PathBuf,
    root_index: usize,
    depth: usize,
    root_dev: Option<u64>,
    already_emitted: bool,
    is_root: bool,
}

struct Shared {
    pending: AtomicUsize,
    hardlinks: Mutex<HashSet<(u64, u64)>>,
}

/// Walks roots in parallel with a bounded work queue and a bounded result
/// channel. Symlinks are never followed. Metadata is read in worker threads,
/// file contents are never opened.
pub fn walk<F>(
    roots: &[PathBuf],
    options: &WalkOptions,
    cancel: &CancelToken,
    mut callback: F,
) -> WalkStats
where
    F: FnMut(WalkEvent),
{
    let roots = dedupe_roots(roots);
    let mut stats = WalkStats {
        roots: roots.len() as u64,
        ..WalkStats::default()
    };
    if roots.is_empty() {
        return stats;
    }

    let threads = options.threads.clamp(1, 32);
    let queue_capacity = options
        .queue_capacity
        .max(roots.len().saturating_add(threads))
        .max(16);
    let (job_tx, job_rx) = bounded::<Option<Job>>(queue_capacity);
    let (result_tx, result_rx) = bounded::<WalkEvent>(queue_capacity);
    let shared = Arc::new(Shared {
        pending: AtomicUsize::new(roots.len()),
        hardlinks: Mutex::new(HashSet::new()),
    });

    let mut prepared_roots = Vec::with_capacity(roots.len());
    for (index, root) in roots.iter().enumerate() {
        if options.refuse_virtual_roots
            && let Some(reason) = virtual_root_reason(root)
        {
            prepared_roots.push((index, root.clone(), Some(reason)));
            continue;
        }
        prepared_roots.push((index, root.clone(), None));
    }

    // Fill the bounded queue before workers start. Capacity is sized for it.
    for (index, root, refusal) in &prepared_roots {
        if let Some(reason) = refusal {
            let event = WalkEvent::Skipped(WalkSkip {
                path: root.clone(),
                root_index: *index,
                reason: reason.clone(),
            });
            stats.record(&event);
            callback(event);
            shared.pending.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let job = Job {
            path: root.clone(),
            root: root.clone(),
            root_index: *index,
            depth: 0,
            root_dev: None,
            already_emitted: false,
            is_root: true,
        };
        if job_tx.send(Some(job)).is_err() {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
        }
    }

    std::thread::scope(|scope| {
        let mut workers = Vec::with_capacity(threads);
        for _ in 0..threads {
            let job_rx = job_rx.clone();
            let result_tx = result_tx.clone();
            let worker_job_tx = job_tx.clone();
            let shared = Arc::clone(&shared);
            let options = options.clone();
            let cancel = cancel.clone();
            workers.push(scope.spawn(move || {
                worker_loop(
                    &job_rx,
                    &result_tx,
                    &worker_job_tx,
                    &shared,
                    &options,
                    &cancel,
                );
            }));
        }
        drop(result_tx);

        let mut stopping = false;
        let mut cancelled = false;
        let mut sender_handle = None;
        loop {
            if !stopping && (cancel.is_cancelled() || shared.pending.load(Ordering::SeqCst) == 0) {
                stopping = true;
                cancelled = cancel.is_cancelled();
                stats.cancelled = cancelled;
                let sender = job_tx.clone();
                sender_handle = Some(scope.spawn(move || {
                    for _ in 0..threads {
                        if sender.send(None).is_err() {
                            break;
                        }
                    }
                }));
            }

            match result_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(event) => {
                    if !cancelled {
                        stats.record(&event);
                        callback(event);
                    }
                }
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
            }
        }

        if let Some(handle) = sender_handle {
            let _ = handle.join();
        }
        for worker in workers {
            let _ = worker.join();
        }
    });

    stats
}

fn worker_loop(
    job_rx: &Receiver<Option<Job>>,
    result_tx: &Sender<WalkEvent>,
    job_tx: &Sender<Option<Job>>,
    shared: &Shared,
    options: &WalkOptions,
    cancel: &CancelToken,
) {
    let mut local = Vec::new();
    while let Ok(Some(job)) = job_rx.recv() {
        if cancel.is_cancelled() {
            shared.pending.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        process_job(&job, result_tx, job_tx, shared, options, cancel, &mut local);
        while let Some(child) = local.pop() {
            if cancel.is_cancelled() {
                break;
            }
            process_job(
                &child, result_tx, job_tx, shared, options, cancel, &mut local,
            );
        }
        shared.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

fn process_job(
    job: &Job,
    result_tx: &Sender<WalkEvent>,
    job_tx: &Sender<Option<Job>>,
    shared: &Shared,
    options: &WalkOptions,
    cancel: &CancelToken,
    local_overflow: &mut Vec<Job>,
) {
    let metadata = match std::fs::symlink_metadata(&job.path) {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = result_tx.send(WalkEvent::Error(WalkError {
                path: job.path.clone(),
                root_index: job.root_index,
                message: error.to_string(),
                permission_denied: error.kind() == std::io::ErrorKind::PermissionDenied,
            }));
            return;
        }
    };
    let kind = kind_of(&metadata);
    let identity = FileIdentity::from_metadata(&metadata);
    let root_dev = job.root_dev.unwrap_or(identity.dev);
    if job.is_root && kind == EntryKind::Symlink {
        let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
            path: job.path.clone(),
            root_index: job.root_index,
            reason: SkipReason::RootSymlink,
        }));
        return;
    }
    if !job.already_emitted {
        let duplicate =
            kind == EntryKind::File && is_hardlink_duplicate(&shared.hardlinks, &identity);
        let entry = WalkEntry {
            path: job.path.clone(),
            root: job.root.clone(),
            root_index: job.root_index,
            depth: job.depth,
            kind,
            identity,
            modified: metadata.modified().ok(),
            duplicate_hardlink: duplicate,
        };
        if result_tx.send(WalkEvent::Entry(entry)).is_err() {
            return;
        }
    }
    if kind != EntryKind::Directory {
        return;
    }
    if options
        .max_depth
        .is_some_and(|max_depth| job.depth >= max_depth)
    {
        if !job.already_emitted {
            let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
                path: job.path.clone(),
                root_index: job.root_index,
                reason: SkipReason::MaxDepth,
            }));
        }
        return;
    }

    let directory = match std::fs::read_dir(&job.path) {
        Ok(directory) => directory,
        Err(error) => {
            let _ = result_tx.send(WalkEvent::Error(WalkError {
                path: job.path.clone(),
                root_index: job.root_index,
                message: error.to_string(),
                permission_denied: error.kind() == std::io::ErrorKind::PermissionDenied,
            }));
            return;
        }
    };

    for entry_result in directory {
        if cancel.is_cancelled() {
            return;
        }
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(error) => {
                let _ = result_tx.send(WalkEvent::Error(WalkError {
                    path: job.path.clone(),
                    root_index: job.root_index,
                    message: error.to_string(),
                    permission_denied: error.kind() == std::io::ErrorKind::PermissionDenied,
                }));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name();
        if !options.include_hidden && is_hidden(&name) {
            let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
                path,
                root_index: job.root_index,
                reason: SkipReason::Hidden,
            }));
            continue;
        }
        if options
            .excluded_paths
            .iter()
            .any(|excluded| path.starts_with(excluded))
        {
            let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
                path,
                root_index: job.root_index,
                reason: SkipReason::Excluded,
            }));
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = result_tx.send(WalkEvent::Error(WalkError {
                    path,
                    root_index: job.root_index,
                    message: error.to_string(),
                    permission_denied: error.kind() == std::io::ErrorKind::PermissionDenied,
                }));
                continue;
            }
        };
        let kind = kind_of(&metadata);
        let identity = FileIdentity::from_metadata(&metadata);
        let duplicate =
            kind == EntryKind::File && is_hardlink_duplicate(&shared.hardlinks, &identity);
        let child_entry = WalkEntry {
            path: path.clone(),
            root: job.root.clone(),
            root_index: job.root_index,
            depth: job.depth + 1,
            kind,
            identity: identity.clone(),
            modified: metadata.modified().ok(),
            duplicate_hardlink: duplicate,
        };
        if result_tx.send(WalkEvent::Entry(child_entry)).is_err() {
            return;
        }
        if kind != EntryKind::Directory {
            if kind == EntryKind::Symlink {
                let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
                    path,
                    root_index: job.root_index,
                    reason: SkipReason::Symlink,
                }));
            }
            continue;
        }
        if options
            .excluded_dir_names
            .iter()
            .any(|excluded| excluded == &name)
        {
            continue;
        }
        if options.skip_external_volumes && identity.dev != root_dev {
            let _ = result_tx.send(WalkEvent::Skipped(WalkSkip {
                path,
                root_index: job.root_index,
                reason: SkipReason::ExternalVolume,
            }));
            continue;
        }
        let child_job = Job {
            path,
            root: job.root.clone(),
            root_index: job.root_index,
            depth: job.depth + 1,
            root_dev: Some(root_dev),
            already_emitted: true,
            is_root: false,
        };
        shared.pending.fetch_add(1, Ordering::SeqCst);
        match job_tx.try_send(Some(child_job)) {
            Ok(()) => {}
            Err(TrySendError::Full(Some(child_job))) => {
                // All workers must not block enqueueing into a full bounded
                // queue: that would deadlock the pool. The worker processes
                // overflow locally without recursion. The parent's pending
                // count keeps the walk alive until the local work is done.
                shared.pending.fetch_sub(1, Ordering::SeqCst);
                local_overflow.push(child_job);
            }
            Err(_) => {
                shared.pending.fetch_sub(1, Ordering::SeqCst);
                return;
            }
        }
    }
}

fn kind_of(metadata: &std::fs::Metadata) -> EntryKind {
    if metadata.file_type().is_symlink() {
        EntryKind::Symlink
    } else if metadata.is_dir() {
        EntryKind::Directory
    } else if metadata.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

fn is_hardlink_duplicate(seen: &Mutex<HashSet<(u64, u64)>>, identity: &FileIdentity) -> bool {
    if identity.nlink <= 1 {
        return false;
    }
    match seen.lock() {
        Ok(mut seen) => !seen.insert((identity.dev, identity.ino)),
        Err(_) => false,
    }
}

fn is_hidden(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy().starts_with('.')
}

fn virtual_root_reason(path: &Path) -> Option<SkipReason> {
    for prefix in [
        "/Volumes",
        "/Network",
        "/System/Volumes",
        "/dev",
        "/proc",
        "/.Spotlight-V100",
        "/.fseventsd",
    ] {
        if path == Path::new(prefix) || path.starts_with(prefix) {
            return Some(SkipReason::Excluded);
        }
    }
    None
}

/// Removes duplicate and nested roots. A parent walk already covers children.
#[must_use]
pub fn dedupe_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut normalized: Vec<PathBuf> = roots
        .iter()
        .filter(|root| !root.as_os_str().is_empty())
        .map(|root| normalize_lexically(root))
        .collect();
    normalized.sort();
    normalized.dedup();
    let mut result: Vec<PathBuf> = Vec::new();
    for root in normalized {
        if result.iter().any(|existing| root.starts_with(existing)) {
            continue;
        }
        result.retain(|existing| !existing.starts_with(&root));
        result.push(root);
    }
    result
}

/// Filters to existing paths while preserving order and removing duplicates.
#[must_use]
pub fn existing_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let existing: Vec<PathBuf> = roots
        .iter()
        .filter(|root| std::fs::symlink_metadata(root).is_ok())
        .cloned()
        .collect();
    dedupe_roots(&existing)
}

#[must_use]
pub fn display_entry(entry: &WalkEntry) -> String {
    display(&entry.path)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tempfile::tempdir;

    use super::*;

    fn collect(roots: &[PathBuf], options: &WalkOptions) -> (WalkStats, Vec<WalkEvent>) {
        let token = CancelToken::new_local();
        let mut events = Vec::new();
        let stats = walk(roots, options, &token, |event| events.push(event));
        (stats, events)
    }

    #[test]
    fn counts_hardlinks_once() {
        let dir = tempdir().unwrap();
        let original = dir.path().join("a");
        std::fs::write(&original, vec![7_u8; 4096]).unwrap();
        std::fs::hard_link(&original, dir.path().join("b")).unwrap();
        let options = WalkOptions {
            threads: 2,
            ..WalkOptions::default()
        };
        let (stats, events) = collect(&[dir.path().to_path_buf()], &options);
        let files: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                WalkEvent::Entry(entry) if entry.is_regular_file() => Some(entry),
                _ => None,
            })
            .collect();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files
                .iter()
                .filter(|entry| entry.duplicate_hardlink)
                .count(),
            1
        );
        assert_eq!(stats.hardlink_duplicates, 1);
        assert_eq!(stats.logical_bytes, 4096);
    }

    #[test]
    fn does_not_follow_symlinks() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"secret").unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let (stats, _) = collect(&[root], &WalkOptions::default());
        assert_eq!(stats.files_seen, 0);
        assert_eq!(stats.symlinks_seen, 1);
        assert!(
            stats
                .skipped
                .get("symlink-not-followed")
                .is_some_and(|count| *count == 1)
        );
    }

    #[test]
    fn cancellation_stops_walk() {
        let dir = tempdir().unwrap();
        for index in 0..200 {
            let child = dir.path().join(format!("dir-{index}"));
            std::fs::create_dir(&child).unwrap();
            std::fs::write(child.join("file"), b"x").unwrap();
        }
        let token = CancelToken::new_local();
        let mut count = 0;
        let start = std::time::Instant::now();
        let stats = walk(
            &[dir.path().to_path_buf()],
            &WalkOptions {
                threads: 2,
                ..WalkOptions::default()
            },
            &token,
            |_| {
                count += 1;
                if count > 10 {
                    token.cancel();
                }
            },
        );
        assert!(stats.cancelled);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn permission_errors_do_not_stop_the_walk() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .prefix("purge-perm-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(dir.path().join("visible.txt"), b"visible").unwrap();
        let permissions = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(&blocked, permissions).unwrap();
        let (stats, _) = collect(&[dir.path().to_path_buf()], &WalkOptions::default());
        let result = std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700));
        assert!(result.is_ok());
        assert!(stats.errors >= 1, "expected a permission error");
        assert!(stats.files_counted >= 1, "walk should continue");
    }

    #[test]
    fn sparse_files_are_measured_by_allocated_blocks() {
        let dir = tempfile::Builder::new()
            .prefix("purge-sparse-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let sparse = dir.path().join("sparse.bin");
        let file = std::fs::File::create(&sparse).unwrap();
        file.set_len(8 * 1024 * 1024).unwrap();
        drop(file);
        let (stats, events) = collect(&[dir.path().to_path_buf()], &WalkOptions::default());
        assert_eq!(stats.logical_bytes, 8 * 1024 * 1024);
        assert!(stats.allocated_bytes < stats.logical_bytes);
        assert!(
            events
                .iter()
                .any(|event| matches!(event, WalkEvent::Entry(entry) if entry.path == sparse))
        );
    }

    #[test]
    fn bounded_queue_does_not_deadlock_under_fanout() {
        let dir = tempfile::Builder::new()
            .prefix("purge-fanout-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let root = dir.path().join("root");
        for outer in 0..40 {
            let path = root.join(format!("outer-{outer}"));
            for inner in 0..40 {
                let leaf = path.join(format!("inner-{inner}"));
                std::fs::create_dir_all(&leaf).unwrap();
                std::fs::write(leaf.join("file"), b"x").unwrap();
            }
        }
        let options = WalkOptions {
            threads: 4,
            queue_capacity: 4,
            ..WalkOptions::default()
        };
        let token = CancelToken::new_local();
        let started = std::time::Instant::now();
        let stats = walk(std::slice::from_ref(&root), &options, &token, |_| {});
        assert!(stats.files_seen >= 1600);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn virtual_roots_are_refused_without_traversal() {
        let (stats, events) = collect(
            &[PathBuf::from("/Volumes"), PathBuf::from("/Network")],
            &WalkOptions::default(),
        );
        assert_eq!(stats.files_seen, 0);
        assert_eq!(stats.directories_seen, 0);
        assert_eq!(stats.skipped.get("excluded").copied(), Some(2));
        assert!(
            events
                .iter()
                .all(|event| matches!(event, WalkEvent::Skipped(_)))
        );
    }

    #[test]
    fn dedupes_nested_roots() {
        let roots = vec![
            PathBuf::from("/Users/a/Developer"),
            PathBuf::from("/Users/a/Developer/app"),
            PathBuf::from("/Users/a/Developer"),
        ];
        assert_eq!(
            dedupe_roots(&roots),
            vec![PathBuf::from("/Users/a/Developer")]
        );
    }
}
