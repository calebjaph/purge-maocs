use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};

/// Signatures for detecting browser cache roots. The cache roots contain
/// regenerable data only; cookies, profiles, history and user databases live
/// elsewhere and are protected by policy.
#[must_use]
pub fn rules(home: &Path, _config: &Config) -> Vec<GroupRule> {
    let cache = home.join("Library/Caches");
    let entries = [
        (
            "browser.chrome",
            "Google/Chrome",
            vec!["Google Chrome", "Chrome"],
        ),
        (
            "browser.chrome-alt",
            "com.google.Chrome",
            vec!["Google Chrome", "Chrome"],
        ),
        ("browser.chromium", "Chromium", vec!["Chromium"]),
        (
            "browser.brave",
            "BraveSoftware/Brave-Browser",
            vec!["Brave Browser", "Brave"],
        ),
        ("browser.edge", "Microsoft Edge", vec!["Microsoft Edge"]),
        (
            "browser.brave-alt",
            "com.brave.Browser",
            vec!["Brave Browser", "Brave"],
        ),
        (
            "browser.edge-legacy",
            "com.microsoft.edgemac",
            vec!["Microsoft Edge"],
        ),
        ("browser.firefox", "Firefox", vec!["firefox"]),
        ("browser.safari", "com.apple.Safari", vec!["Safari"]),
        ("browser.arc", "Arc", vec!["Arc"]),
        (
            "browser.arc-browser",
            "company.thebrowser.Browser",
            vec!["Arc"],
        ),
        ("browser.opera", "com.operasoftware.Opera", vec!["Opera"]),
        (
            "browser.opera-gx",
            "com.operasoftware.OperaGX",
            vec!["Opera"],
        ),
    ];
    entries
        .into_iter()
        .map(|(id, relative, processes)| GroupRule {
            id: id.into(),
            module: "browser.cache".into(),
            target: CleanTarget::Browsers,
            category: Category::BrowserCaches,
            root: cache.join(relative),
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: 0,
            confidence: 90,
            reason: "Regenerable browser cache data".into(),
            recommended_action: "Quit the browser completely, then quarantine this cache".into(),
            process_checks: processes,
            manifest: None,
            leftover: false,
        })
        .collect()
}
