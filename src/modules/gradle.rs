use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::engine::classifier::{ArtifactRule, GroupRule, ManifestRequirement};
use crate::model::{Category, CleanTarget, RiskLevel};

pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    if !config.modules.enable_gradle {
        return Vec::new();
    }
    let age = config.cleanup.minimum_age_days;
    let mut rules = vec![
        GroupRule {
            id: "gradle.cache".into(),
            module: "gradle.cache".into(),
            target: CleanTarget::Gradle,
            category: Category::Developer,
            root: home.join(".gradle/caches"),
            depth: 0,
            risk: RiskLevel::Review,
            min_age_days: age.max(30),
            confidence: 55,
            reason: "Gradle dependency and build caches; offline builds may need re-download"
                .into(),
            recommended_action: "Review before removing; Gradle repopulates caches".into(),
            process_checks: vec!["java", "gradle", "GradleDaemon"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "gradle.wrapper".into(),
            module: "gradle.wrapper".into(),
            target: CleanTarget::Gradle,
            category: Category::Developer,
            root: home.join(".gradle/wrapper/dists"),
            depth: 0,
            risk: RiskLevel::Review,
            min_age_days: age.max(30),
            confidence: 50,
            reason: "Downloaded Gradle distributions; removing requires re-download".into(),
            recommended_action: "Review before removing".into(),
            process_checks: vec!["java", "gradle", "GradleDaemon"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "gradle.maven-repository".into(),
            module: "gradle.maven".into(),
            target: CleanTarget::Gradle,
            category: Category::Developer,
            root: home.join(".m2/repository"),
            depth: 0,
            risk: RiskLevel::Review,
            min_age_days: age.max(30),
            confidence: 45,
            reason: "Local Maven repository; may be required for offline builds".into(),
            recommended_action: "Review manually; do not remove while builds are active".into(),
            process_checks: vec!["java", "mvn"],
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "android.cache".into(),
            module: "gradle.android".into(),
            target: CleanTarget::Gradle,
            category: Category::Developer,
            root: home.join(".android/cache"),
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 78,
            reason: "Android SDK download cache".into(),
            recommended_action: "Quarantine; Android tooling re-downloads as needed".into(),
            process_checks: vec!["studio", "Android Studio", "java"],
            manifest: None,
            leftover: false,
        },
    ];
    for android_studio in existing_child_dirs(&home.join("Library/Caches/Google"), "androidstudio")
    {
        rules.push(GroupRule {
            id: "android.studio-cache".into(),
            module: "gradle.android".into(),
            target: CleanTarget::Gradle,
            category: Category::Developer,
            root: android_studio,
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 75,
            reason: "Android Studio cache directory".into(),
            recommended_action: "Quit Android Studio, then quarantine".into(),
            process_checks: vec!["studio", "Android Studio", "java"],
            manifest: None,
            leftover: false,
        });
    }
    rules
}

pub fn artifacts(_config: &Config) -> Vec<ArtifactRule> {
    vec![ArtifactRule {
        id: "gradle.project-cache".into(),
        module: "gradle.project".into(),
        target: CleanTarget::Gradle,
        dir_name: OsString::from(".gradle"),
        risk: RiskLevel::Review,
        min_age_days: 30,
        confidence: 30,
        reason: "Project-local Gradle cache".into(),
        recommended_action: "Review before removing; Gradle recreates build state".into(),
        process_checks: Vec::new(),
        manifest: Some(ManifestRequirement::ParentAny(&[
            "settings.gradle",
            "settings.gradle.kts",
            "build.gradle",
            "build.gradle.kts",
        ])),
    }]
}

fn existing_child_dirs(parent: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let file_type = entry.file_type().ok()?;
            (file_type.is_dir() && name.starts_with(prefix)).then(|| entry.path())
        })
        .collect()
}
