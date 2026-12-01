pub mod applications;
pub mod backups;
pub mod browsers;
pub mod caches;
pub mod docker;
pub mod downloads;
pub mod duplicates;
pub mod gradle;
pub mod homebrew;
pub mod leftovers;
pub mod logs;
pub mod node;
pub mod other;
pub mod python;
pub mod rust;
pub mod snapshots;
pub mod system;
pub mod temporary;
pub mod xcode;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::engine::classifier::{ArtifactRule, GroupRule};
use crate::model::{Category, CleanTarget, RiskLevel};
use crate::util::exec::which;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleStatus {
    pub name: String,
    pub available: bool,
    pub detail: String,
}

/// All known file-cleanup rules. External workflows (Docker, Homebrew) are
/// assigned to their own targets and never executed by a generic clean.
#[must_use]
pub fn all_group_rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    let mut rules = Vec::new();
    rules.extend(system::rules(home, config));
    rules.extend(browsers::rules(home, config));
    rules.extend(xcode::rules(home, config));
    rules.extend(node::rules(home, config));
    rules.extend(python::rules(home, config));
    rules.extend(rust::rules(home, config));
    rules.extend(gradle::rules(home, config));
    rules.extend(other::rules(home, config));
    rules.extend(homebrew::rules(home, config));
    rules.extend(leftovers::rules(home));
    for custom in config.custom_rules(home) {
        rules.push(GroupRule {
            id: "custom.review-path".into(),
            module: "custom.review".into(),
            target: CleanTarget::Other,
            category: Category::Developer,
            root: custom.path,
            depth: 0,
            risk: RiskLevel::Review,
            min_age_days: custom.minimum_age_days,
            confidence: 25,
            reason: format!("Custom review path: {}", custom.reason),
            recommended_action: "Review manually; custom paths are never SAFE".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        });
    }
    let mut seen = std::collections::HashSet::new();
    rules.retain(|rule| seen.insert((rule.id.clone(), rule.root.clone())));
    rules
}

#[must_use]
pub fn all_artifact_rules(config: &Config) -> Vec<ArtifactRule> {
    let mut rules = Vec::new();
    rules.extend(node::artifacts(config));
    rules.extend(python::artifacts(config));
    rules.extend(rust::artifacts(config));
    rules.extend(gradle::artifacts(config));
    rules
}

/// Broad allowlist of roots a legitimate candidate may live under.
#[must_use]
pub fn all_clean_roots(home: &Path, config: &Config) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = all_group_rules(home, config)
        .into_iter()
        .map(|rule| rule.root)
        .collect();
    roots.extend(config.developer_roots(home));
    roots.extend(config.custom_rules(home).into_iter().map(|rule| rule.path));
    roots.sort();
    roots.dedup();
    roots
}

/// Paths that are not traversed during analysis to reduce privacy exposure and
/// avoid known expensive media-library trees. They remain protected regardless.
#[must_use]
pub fn internal_scan_exclusions(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("Library/Application Support/MobileSync"),
        home.join("Library/Application Support/AddressBook"),
        home.join("Library/Application Support/CallHistoryDB"),
        home.join("Library/Application Support/Knowledge"),
        home.join("Library/Application Support/com.apple.TCC"),
        home.join("Library/Application Support/Purge"),
        home.join("Library/CloudStorage"),
        home.join("Library/Mobile Documents"),
        home.join("Library/Containers/com.apple.Safari"),
    ]
}

#[must_use]
pub fn module_statuses(home: &Path, config: &Config) -> Vec<ModuleStatus> {
    let mut statuses = vec![
        ModuleStatus {
            name: "system".into(),
            available: true,
            detail: "Caches, logs, diagnostics and user temporary items".into(),
        },
        ModuleStatus {
            name: "xcode".into(),
            available: which("xcodebuild").is_some()
                || home.join("Library/Developer/Xcode").exists(),
            detail: "DerivedData and regenerable Xcode caches".into(),
        },
        ModuleStatus {
            name: "node".into(),
            available: config.modules.enable_node
                && (which("node").is_some() || which("npm").is_some()),
            detail: "npm, Yarn, pnpm, Bun caches and project artifacts (review)".into(),
        },
        ModuleStatus {
            name: "python".into(),
            available: config.modules.enable_python && which("python3").is_some(),
            detail: "pip/uv/pytest caches, __pycache__ and virtual environments (review)".into(),
        },
        ModuleStatus {
            name: "rust".into(),
            available: config.modules.enable_rust && which("cargo").is_some(),
            detail: "Cargo caches and project target directories (review)".into(),
        },
        ModuleStatus {
            name: "homebrew".into(),
            available: config.modules.enable_homebrew && which("brew").is_some(),
            detail: "Official `brew cleanup` integration; no Cellar manipulation".into(),
        },
        ModuleStatus {
            name: "docker".into(),
            available: config.modules.enable_docker && docker::detect(),
            detail: "Official Docker CLI; dangling images/build cache only, never volumes".into(),
        },
        ModuleStatus {
            name: "gradle".into(),
            available: config.modules.enable_gradle
                && (home.join(".gradle").exists() || which("gradle").is_some()),
            detail: "Gradle/Maven caches, Android Studio caches (review)".into(),
        },
        ModuleStatus {
            name: "browsers".into(),
            available: browsers::rules(home, config)
                .iter()
                .any(|rule| rule.root.exists()),
            detail: "Regenerable browser caches only; cookies/profiles are protected".into(),
        },
        ModuleStatus {
            name: "leftovers".into(),
            available: true,
            detail: "Application-correlated review candidates; never SAFE".into(),
        },
        ModuleStatus {
            name: "snapshots".into(),
            available: which("tmutil").is_some(),
            detail: "Informational APFS snapshots; deletion is disabled".into(),
        },
    ];
    statuses.sort_by(|left, right| left.name.cmp(&right.name));
    statuses
}
