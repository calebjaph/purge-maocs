use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};

/// Additional developer ecosystems supported without manipulating SDKs or
/// user configuration. All removable paths are caches or downloadable stores.
#[must_use]
pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    let age = config.cleanup.minimum_age_days;
    let cache = home.join("Library/Caches");
    let app_support = home.join("Library/Application Support");
    let mut rules = Vec::new();

    let mut push = |id: &str,
                    module: &str,
                    root: std::path::PathBuf,
                    risk: RiskLevel,
                    min_age: u64,
                    confidence: u8,
                    reason: &str,
                    processes: Vec<&'static str>| {
        rules.push(GroupRule {
            id: id.into(),
            module: module.into(),
            target: CleanTarget::Other,
            category: Category::Developer,
            root,
            depth: 0,
            risk,
            min_age_days: min_age,
            confidence,
            reason: reason.into(),
            recommended_action: "Quarantine cache data only; never SDKs or user configuration"
                .into(),
            process_checks: processes,
            manifest: None,
            leftover: false,
        });
    };

    push(
        "cocoapods.cache",
        "cocoapods.cache",
        cache.join("CocoaPods"),
        RiskLevel::Safe,
        age,
        82,
        "CocoaPods download cache",
        vec!["pod", "ruby"],
    );
    push(
        "flutter.engine-cache",
        "flutter.cache",
        cache.join("flutter_engine"),
        RiskLevel::Safe,
        age,
        75,
        "Flutter engine download cache",
        vec!["flutter", "dart"],
    );
    push(
        "flutter.pub-cache",
        "flutter.pub",
        home.join(".pub-cache"),
        RiskLevel::Review,
        age.max(30),
        50,
        "Dart/Flutter package cache; removal breaks offline builds until re-download",
        vec!["flutter", "dart", "pub"],
    );
    push(
        "go.build-cache",
        "go.build",
        cache.join("go-build"),
        RiskLevel::Safe,
        age,
        82,
        "Go build cache",
        vec!["go"],
    );
    push(
        "go.module-cache",
        "go.modules",
        home.join("go/pkg/mod/cache/download"),
        RiskLevel::Review,
        age.max(30),
        52,
        "Go module download cache; offline builds may need re-download",
        vec!["go"],
    );
    push(
        "ruby.bundler-cache",
        "ruby.bundler",
        home.join(".bundle/cache"),
        RiskLevel::Safe,
        age,
        78,
        "Bundler gem cache",
        vec!["ruby", "bundle"],
    );
    push(
        "php.composer-cache",
        "php.composer",
        cache.join("composer"),
        RiskLevel::Safe,
        age,
        78,
        "Composer package cache",
        vec!["php", "composer"],
    );
    push(
        "php.composer-legacy-cache",
        "php.composer",
        home.join(".composer/cache"),
        RiskLevel::Safe,
        age,
        78,
        "Composer package cache",
        vec!["php", "composer"],
    );
    push(
        "playwright.browser-cache",
        "playwright.cache",
        cache.join("ms-playwright"),
        RiskLevel::Review,
        age.max(30),
        45,
        "Playwright browser binaries; removing requires a new install",
        vec!["node", "playwright"],
    );

    for product in ["Code", "Cursor"] {
        let base = app_support.join(product);
        for cache_name in [
            "Cache",
            "CachedData",
            "CachedExtensionVSIXs",
            "Code Cache",
            "GPUCache",
            "DawnGraphiteCache",
            "DawnWebGPUCache",
            "CachedProfilesData",
        ] {
            let root = base.join(cache_name);
            if root.exists() {
                push(
                    "vscode.cache",
                    "vscode.cache",
                    root,
                    RiskLevel::Safe,
                    age,
                    78,
                    "Editor cache; regenerated on demand",
                    vec!["Code", "Cursor", "Electron"],
                );
            }
        }
    }

    for entry in std::fs::read_dir(home.join(".gem/ruby"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let path = entry.path().join("cache");
        if path.is_dir() {
            push(
                "ruby.gem-cache",
                "ruby.gem",
                path,
                RiskLevel::Safe,
                age,
                75,
                "Ruby gem download cache",
                vec!["ruby", "gem"],
            );
        }
    }

    rules.retain(|rule| rule.root.exists());
    rules
}
