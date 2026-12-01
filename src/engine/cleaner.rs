use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::engine::classifier::Candidate;
use crate::engine::verifier;
use crate::error::{PurgeError, Result};
use crate::model::RiskLevel;
use crate::safety::SafetyPolicy;
use crate::safety::quarantine::QuarantineEngine;
use crate::storage::history::{History, OperationStatus, OperationTotals};
use crate::storage::{AppPaths, OperationLock};
use crate::util::cancel::CancelToken;
use crate::util::fs::remove_tree_no_follow;
use crate::util::path::display;

#[derive(Debug, Clone)]
pub struct CleanOptions {
    pub dry_run: bool,
    pub permanent: bool,
    pub deep: bool,
    pub target_label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanItemStatus {
    Quarantined,
    PermanentlyDeleted,
    DryRun,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanItemResult {
    pub candidate_id: String,
    pub path: String,
    pub risk: RiskLevel,
    pub status: CleanItemStatus,
    pub allocated_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanProgress {
    pub index: usize,
    pub total: usize,
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanOutcome {
    pub operation_id: Option<i64>,
    pub selected: u64,
    pub cleaned: u64,
    pub quarantined: u64,
    pub permanently_deleted: u64,
    pub skipped: u64,
    pub failed: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub quarantined_bytes: u64,
    pub freed_bytes: u64,
    pub cancelled: bool,
    pub results: Vec<CleanItemResult>,
}

/// Executes a previously displayed plan. Every item is revalidated, symbolic
/// links are refused, open files are checked with lsof, and moves use atomic
/// same-volume rename into quarantine.
#[allow(clippy::too_many_arguments)]
pub fn execute(
    paths: &AppPaths,
    config: &Config,
    policy: &SafetyPolicy,
    candidates: &[Candidate],
    allowed_roots: &[PathBuf],
    options: &CleanOptions,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(&CleanProgress),
) -> Result<CleanOutcome> {
    let candidates = dedupe_for_execution(candidates);
    tracing::info!(
        target: "purge.operation",
        kind = "clean",
        dry_run = options.dry_run,
        permanent = options.permanent,
        items = candidates.len(),
        "clean operation started"
    );
    let mut outcome = CleanOutcome {
        selected: candidates.len() as u64,
        ..CleanOutcome::default()
    };
    if candidates.is_empty() {
        return Ok(outcome);
    }
    let _lock = if options.dry_run {
        None
    } else {
        Some(OperationLock::acquire(&paths.operation_lock_file)?)
    };
    let history = if options.dry_run {
        None
    } else {
        paths.ensure_layout()?;
        Some(History::open(&paths.db_file)?)
    };
    if let Some(history) = &history {
        let _ = history.mark_all_running_interrupted();
        let policy = SafetyPolicy::new(paths.home.clone(), config);
        let engine = QuarantineEngine::new(paths, history, &policy, config);
        let _ = engine.recover_pending();
    }
    let process_snapshot = if options.dry_run {
        None
    } else {
        Some(crate::platform::macos::processes::ProcessSnapshot::capture())
    };
    let browser_running = process_snapshot
        .as_ref()
        .map(|snapshot| !crate::platform::macos::processes::browser_active(snapshot).is_empty())
        .unwrap_or(false);
    let xcode_running = process_snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.is_any_running(&["Xcode", "xcodebuild", "Simulator"]));
    let operation_id = if let Some(history) = &history {
        Some(history.begin_operation(
            "clean",
            options.target_label.as_deref(),
            Some(&format!(
                "dry_run={} permanent={}",
                options.dry_run, options.permanent
            )),
        )?)
    } else {
        None
    };
    outcome.operation_id = operation_id;

    for (index, candidate) in candidates.iter().enumerate() {
        progress(&CleanProgress {
            index: index + 1,
            total: candidates.len(),
            path: display(&candidate.path),
        });
        if cancel.is_cancelled() {
            outcome.cancelled = true;
            outcome.skipped += (candidates.len() - index) as u64;
            break;
        }
        if candidate.module.starts_with("homebrew.") {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "Homebrew caches are managed by `purge clean homebrew`; direct file removal is disabled",
                0,
            ));
            continue;
        }
        if !candidate.risk_level.is_cleanable() {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "risk level is not eligible for automated cleanup",
                0,
            ));
            continue;
        }
        if !options.deep && candidate.risk_level != RiskLevel::Safe {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "REVIEW item requires --deep or interactive selection",
                0,
            ));
            continue;
        }
        if !options.dry_run
            && candidate.category == crate::model::Category::BrowserCaches
            && browser_running
        {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "a browser is currently running; quit it before cleaning browser caches",
                0,
            ));
            continue;
        }
        if !options.dry_run
            && candidate.category == crate::model::Category::ApplicationLeftovers
            && process_snapshot
                .as_ref()
                .is_some_and(|snapshot| leftover_process_active(candidate, snapshot))
        {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "a matching application process is running; quit it before cleaning leftovers",
                0,
            ));
            continue;
        }
        if !options.dry_run && candidate.module.starts_with("xcode.") && xcode_running {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                "Xcode/Simulator is currently running; quit it before cleaning Xcode caches",
                0,
            ));
            continue;
        }
        if options.dry_run {
            match verifier::verify(candidate, policy, config, allowed_roots, false) {
                Ok(_) => {
                    outcome.cleaned += 1;
                    outcome.logical_bytes =
                        outcome.logical_bytes.saturating_add(candidate.logical_size);
                    outcome.allocated_bytes = outcome
                        .allocated_bytes
                        .saturating_add(candidate.allocated_size);
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::DryRun,
                        "identity valid; no files modified",
                        0,
                    ));
                }
                Err(error) => {
                    outcome.failed += 1;
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::Failed,
                        &error.to_string(),
                        0,
                    ));
                }
            }
            continue;
        }

        let Some(history) = &history else {
            outcome.failed += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Failed,
                "internal error: history unavailable",
                0,
            ));
            continue;
        };
        if let Err(error) = verifier::verify(candidate, policy, config, allowed_roots, true) {
            outcome.skipped += 1;
            outcome.results.push(item_result(
                candidate,
                CleanItemStatus::Skipped,
                &error.to_string(),
                0,
            ));
            continue;
        }

        if options.permanent {
            match permanently_delete(candidate, policy, config, allowed_roots) {
                Ok(freed) => {
                    outcome.cleaned += 1;
                    outcome.permanently_deleted += 1;
                    outcome.logical_bytes =
                        outcome.logical_bytes.saturating_add(candidate.logical_size);
                    outcome.allocated_bytes = outcome
                        .allocated_bytes
                        .saturating_add(candidate.allocated_size);
                    outcome.freed_bytes = outcome.freed_bytes.saturating_add(freed);
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::PermanentlyDeleted,
                        "permanently deleted by explicit request",
                        freed,
                    ));
                }
                Err(error) => {
                    outcome.failed += 1;
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::Failed,
                        &error.to_string(),
                        0,
                    ));
                }
            }
        } else {
            let engine = QuarantineEngine::new(paths, history, policy, config);
            match engine.quarantine(&candidate.quarantine_request(), allowed_roots, operation_id) {
                Ok(record) => {
                    outcome.cleaned += 1;
                    outcome.quarantined += 1;
                    outcome.logical_bytes =
                        outcome.logical_bytes.saturating_add(candidate.logical_size);
                    outcome.allocated_bytes = outcome
                        .allocated_bytes
                        .saturating_add(candidate.allocated_size);
                    outcome.quarantined_bytes = outcome
                        .quarantined_bytes
                        .saturating_add(record.allocated_size);
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::Quarantined,
                        "moved to quarantine; space is not freed until empty",
                        0,
                    ));
                }
                Err(error) => {
                    outcome.failed += 1;
                    outcome.results.push(item_result(
                        candidate,
                        CleanItemStatus::Failed,
                        &error.to_string(),
                        0,
                    ));
                }
            }
        }
    }

    if let (Some(history), Some(operation_id)) = (&history, operation_id) {
        let totals = OperationTotals {
            items: outcome.cleaned,
            logical_bytes: outcome.logical_bytes,
            allocated_bytes: outcome.allocated_bytes,
            quarantined_bytes: outcome.quarantined_bytes,
            freed_bytes: outcome.freed_bytes,
            skipped: outcome.skipped,
            failed: outcome.failed,
        };
        let status = if outcome.cancelled {
            OperationStatus::Cancelled
        } else if outcome.failed > 0 || (outcome.cleaned == 0 && outcome.skipped > 0) {
            OperationStatus::Partial
        } else {
            OperationStatus::Completed
        };
        let error = if outcome.failed > 0 {
            Some(format!("{} item(s) failed", outcome.failed))
        } else {
            None
        };
        let detail = serde_json::to_string(&outcome.results).ok();
        history.finish_operation(
            operation_id,
            status,
            &totals,
            error.as_deref(),
            detail.as_deref(),
        )?;
    }
    tracing::info!(
        target: "purge.operation",
        cleaned = outcome.cleaned,
        quarantined = outcome.quarantined,
        failed = outcome.failed,
        skipped = outcome.skipped,
        freed_bytes = outcome.freed_bytes,
        quarantined_bytes = outcome.quarantined_bytes,
        cancelled = outcome.cancelled,
        "clean operation finished"
    );
    Ok(outcome)
}

fn permanently_delete(
    candidate: &Candidate,
    policy: &SafetyPolicy,
    config: &Config,
    allowed_roots: &[PathBuf],
) -> Result<u64> {
    // Recheck identity immediately before the irreversible operation.
    verifier::verify(candidate, policy, config, allowed_roots, false)?;
    let metadata = std::fs::symlink_metadata(&candidate.path)
        .map_err(|error| PurgeError::io(&candidate.path, error))?;
    if !candidate.identity.matches_metadata(&metadata) {
        return Err(PurgeError::StaleIdentity(display(&candidate.path)));
    }
    remove_tree_no_follow(&candidate.path)
}

fn leftover_process_active(
    candidate: &Candidate,
    snapshot: &crate::platform::macos::processes::ProcessSnapshot,
) -> bool {
    let Some(name) = candidate
        .path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
    else {
        return false;
    };
    let mut identifier = name.as_str();
    for suffix in [".savedstate", ".plist", ".binarycookies"] {
        if let Some(stripped) = identifier.strip_suffix(suffix) {
            identifier = stripped;
        }
    }
    let identifier = identifier
        .trim_start_matches("group.")
        .trim_start_matches("systemgroup.");
    if identifier.len() < 4 {
        return false;
    }
    snapshot.all().iter().any(|process| {
        process.name.to_ascii_lowercase().contains(identifier)
            || process.executable.as_ref().is_some_and(|path| {
                path.to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(identifier)
            })
    })
}

fn item_result(
    candidate: &Candidate,
    status: CleanItemStatus,
    message: &str,
    allocated_bytes: u64,
) -> CleanItemResult {
    CleanItemResult {
        candidate_id: candidate.id.clone(),
        path: display(&candidate.path),
        risk: candidate.risk_level,
        status,
        allocated_bytes,
        message: message.to_string(),
    }
}

/// Removes overlapping children when a parent is also selected, so actions are
/// independent and do not fail after a parent move.
#[must_use]
pub fn dedupe_for_execution(candidates: &[Candidate]) -> Vec<Candidate> {
    let mut sorted: Vec<&Candidate> = candidates.iter().collect();
    sorted.sort_by(|left, right| {
        left.path
            .components()
            .count()
            .cmp(&right.path.components().count())
            .then_with(|| left.path.cmp(&right.path))
    });
    let mut selected: Vec<Candidate> = Vec::new();
    for candidate in sorted {
        if selected
            .iter()
            .any(|existing| candidate.path.starts_with(&existing.path))
        {
            continue;
        }
        selected.push(candidate.clone());
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, CleanTarget, FileIdentity};

    fn candidate(path: &std::path::Path) -> Candidate {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        Candidate {
            id: uuid::Uuid::new_v4().to_string(),
            path: path.to_path_buf(),
            category: Category::Caches,
            target: CleanTarget::Caches,
            module: "test".into(),
            logical_size: metadata.len(),
            allocated_size: 4096,
            last_modified: "now".into(),
            owner: "test".into(),
            risk_level: RiskLevel::Safe,
            confidence: 90,
            reason: "test".into(),
            rule_id: "test".into(),
            recommended_action: "test".into(),
            is_dir: metadata.is_dir(),
            item_count: 1,
            evidence: Vec::new(),
            identity: FileIdentity::from_metadata(&metadata),
        }
    }

    #[test]
    fn children_of_selected_parent_are_dropped() {
        let parent = PathBuf::from("/tmp/parent");
        let child = parent.join("child");
        let a = Candidate {
            id: "a".into(),
            path: parent,
            ..candidate_for_shape()
        };
        let b = Candidate {
            id: "b".into(),
            path: child,
            ..candidate_for_shape()
        };
        let deduped = dedupe_for_execution(&[b, a]);
        assert_eq!(deduped.len(), 1);
    }

    fn candidate_for_shape() -> Candidate {
        Candidate {
            id: "shape".into(),
            path: PathBuf::from("/tmp"),
            category: Category::Caches,
            target: CleanTarget::Caches,
            module: "test".into(),
            logical_size: 0,
            allocated_size: 0,
            last_modified: "now".into(),
            owner: "test".into(),
            risk_level: RiskLevel::Safe,
            confidence: 1,
            reason: "test".into(),
            rule_id: "test".into(),
            recommended_action: "test".into(),
            is_dir: true,
            item_count: 1,
            evidence: Vec::new(),
            identity: FileIdentity {
                dev: 0,
                ino: 0,
                size: 0,
                allocated_size: 0,
                mtime_ns: 0,
                mode: 0,
                uid: 0,
                gid: 0,
                nlink: 1,
                is_dir: true,
            },
        }
    }

    #[test]
    fn dry_run_modifies_nothing() {
        let dir = tempfile::Builder::new()
            .prefix("purge-cleaner-test-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let home = dir.path();
        let cache = home.join("Library/Caches/com.example");
        std::fs::create_dir_all(&cache).unwrap();
        let file = cache.join("cache.bin");
        std::fs::write(&file, b"cache").unwrap();
        let paths = AppPaths {
            home: home.to_path_buf(),
            config_dir: home.join(".config/purge"),
            config_file: home.join(".config/purge/config.toml"),
            data_dir: home.join("Library/Application Support/Purge"),
            db_file: home.join("Library/Application Support/Purge/history.db"),
            last_scan_file: home.join("Library/Application Support/Purge/last_scan.json"),
            quarantine_dir: home.join("Library/Application Support/Purge/Quarantine"),
            log_dir: home.join("Library/Application Support/Purge/logs"),
            log_file: home.join("Library/Application Support/Purge/logs/purge.log"),
            operation_lock_file: home.join("Library/Application Support/Purge/operation.lock"),
            schedule_plist: home.join("Library/LaunchAgents/test.plist"),
        };
        paths.ensure_layout().unwrap();
        let config = Config::default();
        let policy = SafetyPolicy::new(home.to_path_buf(), &config);
        let candidate = candidate(&file);
        let mut progress = |_progress: &CleanProgress| {};
        let outcome = execute(
            &paths,
            &config,
            &policy,
            &[candidate],
            &[home.join("Library/Caches")],
            &CleanOptions {
                dry_run: true,
                permanent: false,
                deep: false,
                target_label: None,
            },
            &CancelToken::new_local(),
            &mut progress,
        )
        .unwrap();
        assert_eq!(outcome.cleaned, 1);
        assert!(file.exists());
    }
}
