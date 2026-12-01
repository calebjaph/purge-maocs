pub mod classifier;
pub mod cleaner;
pub mod optimizer;
pub mod scanner;
pub mod scheduler;
pub mod verifier;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::{Config, Profile};
use crate::error::Result;
use crate::model::{CleanTarget, RiskLevel};
use crate::modules::ModuleStatus;
use crate::modules::applications::ApplicationIndex;
use crate::platform::macos::processes::ProcessSnapshot;
use crate::storage::AppPaths;
use crate::util::cancel::CancelToken;
use crate::util::path::display;

use self::classifier::{Candidate, RiskSummary, filter_artifacts, filter_rules};
use self::scanner::{WalkEntry, WalkEvent, WalkOptions};

pub const SCAN_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanIssue {
    pub path: String,
    pub message: String,
    pub permission_denied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub purge_version: String,
    pub generated_at: String,
    pub duration_ms: u64,
    pub profile: String,
    pub deep: bool,
    pub targets: Vec<String>,
    pub roots: Vec<String>,
    pub files_scanned: u64,
    pub directories_scanned: u64,
    pub symlinks_seen: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub hardlink_duplicates: u64,
    pub sparse_files: u64,
    pub skipped: BTreeMap<String, u64>,
    pub errors: Vec<ScanIssue>,
    pub candidates: Vec<Candidate>,
    pub summary: RiskSummary,
    pub warnings: Vec<String>,
    pub modules: Vec<ModuleStatus>,
    pub apfs_note: String,
}

pub struct ScanRequest<'a> {
    pub paths: &'a AppPaths,
    pub config: &'a Config,
    pub targets: Vec<CleanTarget>,
    pub deep: bool,
    pub profile: Profile,
    pub cancel: CancelToken,
    pub progress: &'a mut dyn FnMut(&WalkEntry),
}

pub struct ScanOutput {
    pub report: ScanReport,
    pub allowed_roots: Vec<PathBuf>,
}

pub fn run(request: &mut ScanRequest<'_>) -> Result<ScanOutput> {
    let started = Instant::now();
    let targets = if request.targets.is_empty() {
        vec![CleanTarget::All]
    } else {
        request.targets.clone()
    };
    let mut warnings = Vec::new();
    let all_rules = crate::modules::all_group_rules(&request.paths.home, request.config);
    let rules = filter_rules(all_rules, &targets);
    let include_artifacts = request.deep
        || targets.iter().any(|target| {
            matches!(
                target,
                CleanTarget::Node
                    | CleanTarget::Python
                    | CleanTarget::Rust
                    | CleanTarget::Gradle
                    | CleanTarget::Other
            )
        });
    let artifacts = if include_artifacts {
        filter_artifacts(crate::modules::all_artifact_rules(request.config), &targets)
    } else {
        Vec::new()
    };
    let developer_roots = if artifacts.is_empty() {
        Vec::new()
    } else {
        request.config.developer_roots(&request.paths.home)
    };
    if !artifacts.is_empty() && developer_roots.is_empty() {
        warnings.push(
            "No developer project roots were found; project artifact rules were skipped.".into(),
        );
    }

    let mut roots: Vec<PathBuf> = rules.iter().map(|rule| rule.root.clone()).collect();
    roots.extend(developer_roots.iter().cloned());
    let roots = scanner::existing_roots(&roots);
    if roots.is_empty() {
        warnings.push("No analysis roots exist for the selected targets.".into());
    }

    let include_leftovers = rules.iter().any(|rule| rule.leftover);
    let applications = if include_leftovers {
        let index = ApplicationIndex::build(&request.paths.home)?;
        warnings.extend(index.warnings.clone());
        Some(index)
    } else {
        None
    };
    let processes = ProcessSnapshot::capture();
    let mut classifier = classifier::Classifier::new(
        request.paths.home.clone(),
        request.config,
        rules,
        artifacts,
        developer_roots.clone(),
        processes,
        applications.as_ref(),
    );

    let mut excluded_paths: Vec<PathBuf> = request.config.excluded_paths(&request.paths.home);
    excluded_paths.extend(crate::modules::internal_scan_exclusions(
        &request.paths.home,
    ));
    let perms = crate::platform::macos::permissions::probe(&request.paths.home);
    if perms.exists && !perms.readable {
        warnings.push(format!(
            "Home directory may not be fully readable: {}",
            perms.detail.unwrap_or_default()
        ));
    }
    let walk_options = WalkOptions {
        threads: request.profile.threads(request.config.scanner.max_threads),
        queue_capacity: request.profile.queue_capacity(),
        max_depth: None,
        include_hidden: request.config.scanner.include_hidden,
        skip_external_volumes: !request.config.scanner.scan_external_volumes,
        excluded_paths,
        ..WalkOptions::default()
    };

    let mut errors = Vec::new();
    let mut error_count = 0_u64;
    let stats = scanner::walk(
        &roots,
        &walk_options,
        &request.cancel,
        |event| match &event {
            WalkEvent::Entry(entry) => {
                classifier.observe(entry);
                (request.progress)(entry);
            }
            WalkEvent::Error(error) => {
                error_count += 1;
                if errors.len() < 200 {
                    errors.push(ScanIssue {
                        path: display(&error.path),
                        message: error.message.clone(),
                        permission_denied: error.permission_denied,
                    });
                }
            }
            WalkEvent::Skipped(_) => {}
        },
    );
    if error_count > errors.len() as u64 {
        warnings.push(format!(
            "{} additional filesystem errors were omitted from the report",
            error_count - errors.len() as u64
        ));
    }
    let (candidates, mut skipped) = classifier.finalize();
    if stats.cancelled && !request.cancel.is_cancelled() {
        warnings.push("Scan stopped early because a limit was reached.".into());
    }
    let summary = RiskSummary::from_candidates(&candidates);
    let modules = crate::modules::module_statuses(&request.paths.home, request.config);
    let apfs_note = "Logical size is not equal to recoverable space. APFS clones, compression, sparse files and snapshots can reduce or eliminate the space reclaimed by deleting a file.".to_string();
    if stats.hardlink_duplicates > 0 {
        warnings.push(format!(
            "{} hard-linked path(s) were counted once to avoid duplicate accounting.",
            stats.hardlink_duplicates
        ));
    }
    if !skipped.is_empty() {
        skipped.sort();
        skipped.dedup();
    }
    for note in skipped.into_iter().take(30) {
        warnings.push(note);
    }
    let report = ScanReport {
        schema_version: SCAN_SCHEMA_VERSION,
        purge_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: crate::util::time::now_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        profile: request.profile.label().to_string(),
        deep: request.deep,
        targets: targets.iter().map(ToString::to_string).collect(),
        roots: roots.iter().map(|root| display(root)).collect(),
        files_scanned: stats.files_total(),
        directories_scanned: stats.directories_seen,
        symlinks_seen: stats.symlinks_seen,
        logical_bytes: stats.logical_bytes,
        allocated_bytes: stats.allocated_bytes,
        hardlink_duplicates: stats.hardlink_duplicates,
        sparse_files: stats.sparse_files,
        skipped: stats.skipped,
        errors,
        summary,
        candidates,
        warnings,
        modules,
        apfs_note,
    };
    let mut allowed_roots = crate::modules::all_clean_roots(&request.paths.home, request.config);
    allowed_roots.sort();
    allowed_roots.dedup();
    Ok(ScanOutput {
        report,
        allowed_roots,
    })
}

/// Filters candidate lists for a clean target and risk policy.
#[must_use]
pub fn candidates_for_target(
    candidates: &[Candidate],
    target: CleanTarget,
    deep: bool,
) -> Vec<Candidate> {
    candidates
        .iter()
        .filter(|candidate| target.matches(candidate.target))
        .filter(|candidate| candidate.module != "homebrew.official")
        .filter(|candidate| {
            candidate.risk_level == RiskLevel::Safe
                || (deep && candidate.risk_level == RiskLevel::Review)
        })
        .cloned()
        .collect()
}

#[must_use]
pub fn path_is_within(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_filter_respects_deep() {
        use crate::model::{Category, FileIdentity};
        let candidate = Candidate {
            id: "x".into(),
            path: PathBuf::from("/tmp/x"),
            category: Category::Caches,
            target: CleanTarget::Caches,
            module: "test".into(),
            logical_size: 1,
            allocated_size: 1,
            last_modified: "now".into(),
            owner: "me".into(),
            risk_level: RiskLevel::Review,
            confidence: 50,
            reason: "test".into(),
            rule_id: "test".into(),
            recommended_action: "test".into(),
            is_dir: false,
            item_count: 1,
            evidence: vec![],
            identity: FileIdentity {
                dev: 1,
                ino: 1,
                size: 1,
                allocated_size: 1,
                mtime_ns: 0,
                mode: 0,
                uid: 1,
                gid: 1,
                nlink: 1,
                is_dir: false,
            },
        };
        assert!(
            candidates_for_target(std::slice::from_ref(&candidate), CleanTarget::Caches, false)
                .is_empty()
        );
        assert_eq!(
            candidates_for_target(&[candidate], CleanTarget::Caches, true).len(),
            1
        );
    }

    #[test]
    fn path_containment_is_component_aware() {
        assert!(path_is_within(
            Path::new("/Users/a/Library/Caches/x"),
            &[PathBuf::from("/Users/a/Library/Caches")]
        ));
        assert!(!path_is_within(
            Path::new("/Users/a/Library/CachesOther"),
            &[PathBuf::from("/Users/a/Library/Caches")]
        ));
    }
}
