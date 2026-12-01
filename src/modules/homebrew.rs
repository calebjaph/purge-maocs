use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};
use crate::util::exec::{ExecOutput, run_capture, which};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomebrewInfo {
    pub available: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub cache_path: Option<PathBuf>,
    pub note: Option<String>,
}

pub fn detect() -> HomebrewInfo {
    let path = which("brew").or_else(|| {
        let arm = Path::new("/opt/homebrew/bin/brew");
        let intel = Path::new("/usr/local/bin/brew");
        arm.exists()
            .then(|| arm.to_path_buf())
            .or_else(|| intel.exists().then(|| intel.to_path_buf()))
    });
    let Some(path) = path else {
        return HomebrewInfo {
            available: false,
            path: None,
            version: None,
            cache_path: None,
            note: Some("Homebrew is not installed".into()),
        };
    };
    let version_output = run_capture(
        &path.to_string_lossy(),
        &["--version"],
        Duration::from_secs(5),
        true,
    )
    .ok();
    let version = version_output
        .filter(|output| output.success)
        .and_then(|output| output.stdout.lines().next().map(ToString::to_string));
    let cache_output = run_capture(
        &path.to_string_lossy(),
        &["--cache"],
        Duration::from_secs(8),
        true,
    )
    .ok()
    .filter(|output| output.success);
    let cache_path = cache_output.map(|output| PathBuf::from(output.stdout.trim()));
    HomebrewInfo {
        available: true,
        path: Some(path),
        version,
        cache_path,
        note: None,
    }
}

/// Cached files are never manipulated directly by Purge's file cleaner.
/// `brew cleanup` is the official, atomic maintenance interface.
#[must_use]
pub fn rules(home: &Path, _config: &Config) -> Vec<GroupRule> {
    vec![GroupRule {
        id: "homebrew.cleanup-notice".into(),
        module: "homebrew.official".into(),
        target: CleanTarget::Homebrew,
        category: Category::Developer,
        root: home.join("Library/Caches/Homebrew"),
        depth: 0,
        risk: RiskLevel::Review,
        min_age_days: 0,
        confidence: 30,
        reason: "Homebrew cache is managed by the official `brew cleanup` command".into(),
        recommended_action:
            "Run `purge clean homebrew` to preview and execute the official command".into(),
        process_checks: vec!["brew"],
        manifest: None,
        leftover: false,
    }]
}

pub fn preview_cleanup() -> Result<ExecOutput, crate::error::PurgeError> {
    let info = detect();
    let Some(path) = info.path else {
        return Err(crate::error::PurgeError::Unavailable(
            "Homebrew is not installed".into(),
        ));
    };
    run_capture(
        &path.to_string_lossy(),
        &["cleanup", "-n"],
        Duration::from_secs(60),
        true,
    )
}

/// Read-only preview of dependencies Homebrew considers no longer needed.
/// Purge does not run `autoremove`; it is a separate destructive decision.
pub fn unused_dependencies_preview() -> Result<ExecOutput, crate::error::PurgeError> {
    let info = detect();
    let Some(path) = info.path else {
        return Err(crate::error::PurgeError::Unavailable(
            "Homebrew is not installed".into(),
        ));
    };
    run_capture(
        &path.to_string_lossy(),
        &["autoremove", "-n"],
        Duration::from_secs(60),
        true,
    )
}

pub fn run_cleanup() -> Result<ExecOutput, crate::error::PurgeError> {
    let info = detect();
    let Some(path) = info.path else {
        return Err(crate::error::PurgeError::Unavailable(
            "Homebrew is not installed".into(),
        ));
    };
    run_capture(
        &path.to_string_lossy(),
        &["cleanup"],
        Duration::from_secs(300),
        true,
    )
}
