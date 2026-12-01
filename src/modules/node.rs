use std::ffi::OsString;
use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::{ArtifactRule, GroupRule, ManifestRequirement};
use crate::model::{Category, CleanTarget, RiskLevel};

pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    if !config.modules.enable_node {
        return Vec::new();
    }
    let age = config.cleanup.minimum_age_days;
    let cache = home.join("Library/Caches");
    let entries = [
        (
            "node.npm-cache",
            home.join(".npm/_cacache"),
            84,
            "npm content-addressed cache",
        ),
        ("node.yarn-cache", cache.join("Yarn"), 82, "Yarn cache"),
        (
            "node.yarn-xdg-cache",
            home.join(".cache/yarn"),
            82,
            "Yarn cache",
        ),
        (
            "node.pnpm-store",
            home.join("Library/pnpm/store"),
            82,
            "pnpm content store",
        ),
        (
            "node.pnpm-xdg-store",
            home.join(".local/share/pnpm/store"),
            82,
            "pnpm content store",
        ),
        (
            "node.pnpm-local-store",
            home.join(".pnpm-store"),
            82,
            "pnpm content store",
        ),
        (
            "node.bun-cache",
            home.join(".bun/install/cache"),
            82,
            "Bun install cache",
        ),
        (
            "node.bun-library-cache",
            cache.join("Bun"),
            82,
            "Bun install cache",
        ),
        (
            "node.gyp-cache",
            cache.join("node-gyp"),
            78,
            "node-gyp headers/cache",
        ),
    ];
    entries
        .into_iter()
        .map(|(id, root, confidence, description)| GroupRule {
            id: id.into(),
            module: "node.cache".into(),
            target: CleanTarget::Node,
            category: Category::Developer,
            root,
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence,
            reason: format!("{description} can be downloaded again"),
            recommended_action: "Quarantine; the package manager repopulates the cache".into(),
            process_checks: vec!["npm", "yarn", "pnpm", "bun"],
            manifest: None,
            leftover: false,
        })
        .collect()
}

pub fn artifacts(_config: &Config) -> Vec<ArtifactRule> {
    vec![
        ArtifactRule {
            id: "node.modules".into(),
            module: "node.modules".into(),
            target: CleanTarget::Node,
            dir_name: OsString::from("node_modules"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 35,
            reason: "Dependency tree for a project; never removed automatically".into(),
            recommended_action: "Review the project, Git status and lockfile before removing"
                .into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentFile("package.json")),
        },
        ArtifactRule {
            id: "node.next-build".into(),
            module: "node.next".into(),
            target: CleanTarget::Node,
            dir_name: OsString::from(".next"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 30,
            reason: "Next.js build output; can be rebuilt".into(),
            recommended_action: "Review before removing; rebuilding may take a long time".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentFile("package.json")),
        },
        ArtifactRule {
            id: "node.turbo-cache".into(),
            module: "node.turbo".into(),
            target: CleanTarget::Node,
            dir_name: OsString::from(".turbo"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 30,
            reason: "Turborepo cache; can be regenerated".into(),
            recommended_action: "Review before removing".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentFile("package.json")),
        },
        ArtifactRule {
            id: "node.parcel-cache".into(),
            module: "node.parcel".into(),
            target: CleanTarget::Node,
            dir_name: OsString::from(".parcel-cache"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 30,
            reason: "Parcel build cache; can be regenerated".into(),
            recommended_action: "Review before removing".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentFile("package.json")),
        },
    ]
}
