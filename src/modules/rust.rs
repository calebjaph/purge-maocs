use std::ffi::OsString;
use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::{ArtifactRule, GroupRule, ManifestRequirement};
use crate::model::{Category, CleanTarget, RiskLevel};

pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    if !config.modules.enable_rust {
        return Vec::new();
    }
    let age = config.cleanup.minimum_age_days;
    vec![
        GroupRule {
            id: "rust.registry-cache".into(),
            module: "rust.cache".into(),
            target: CleanTarget::Rust,
            category: Category::Developer,
            root: home.join(".cargo/registry/cache"),
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 80,
            reason: "Cargo package archives can be downloaded again".into(),
            recommended_action: "Quarantine; Cargo repopulates the registry cache".into(),
            process_checks: vec!["cargo", "rustc"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "rust.registry-src".into(),
            module: "rust.cache".into(),
            target: CleanTarget::Rust,
            category: Category::Developer,
            root: home.join(".cargo/registry/src"),
            depth: 0,
            risk: RiskLevel::Review,
            min_age_days: age.max(14),
            confidence: 55,
            reason: "Extracted crate sources; removing breaks offline builds until re-downloaded"
                .into(),
            recommended_action: "Review before removing".into(),
            process_checks: vec!["cargo", "rustc"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "rust.rustup-downloads".into(),
            module: "rust.rustup".into(),
            target: CleanTarget::Rust,
            category: Category::Developer,
            root: home.join(".rustup/downloads"),
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 82,
            reason: "Incomplete and completed rustup download cache".into(),
            recommended_action: "Quarantine".into(),
            process_checks: vec!["rustup"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "rust.rustup-tmp".into(),
            module: "rust.rustup".into(),
            target: CleanTarget::Rust,
            category: Category::Developer,
            root: home.join(".rustup/tmp"),
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: 1,
            confidence: 80,
            reason: "rustup temporary staging directory".into(),
            recommended_action: "Quarantine when rustup is not running".into(),
            process_checks: vec!["rustup"],
            manifest: None,
            leftover: false,
        },
    ]
}

pub fn artifacts(_config: &Config) -> Vec<ArtifactRule> {
    vec![ArtifactRule {
        id: "rust.target".into(),
        module: "rust.target".into(),
        target: CleanTarget::Rust,
        dir_name: OsString::from("target"),
        risk: RiskLevel::Review,
        min_age_days: 30,
        confidence: 55,
        reason: "Rust build artifacts under a verified Cargo project".into(),
        recommended_action: "Review project activity; `cargo clean` can rebuild the directory"
            .into(),
        process_checks: Vec::new(),
        manifest: Some(ManifestRequirement::ParentFile("Cargo.toml")),
    }]
}

/// Informational list of installed rustup toolchains. Purge never deletes
/// toolchains automatically; old versions may still be required by projects.
#[must_use]
pub fn rustup_toolchains(home: &Path) -> Vec<String> {
    let directory = home.join(".rustup/toolchains");
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            entry
                .file_type()
                .ok()
                .filter(std::fs::FileType::is_dir)
                .map(|_| entry.file_name().to_string_lossy().into_owned())
        })
        .collect();
    names.sort();
    names
}
