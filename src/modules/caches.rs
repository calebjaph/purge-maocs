use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};

/// User cache containers and system cache locations. These are *locations to
/// analyze*, never blanket deletion lists. Each immediate child is a separate
/// unit subject to age, process and content safety checks.
#[must_use]
pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    let age = config.cleanup.minimum_age_days;
    vec![
        GroupRule {
            id: "system.user-cache.group".into(),
            module: "system.cache".into(),
            target: CleanTarget::Caches,
            category: Category::Caches,
            root: home.join("Library/Caches"),
            depth: 1,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 84,
            reason: "Regenerable user cache data that has not been used recently".into(),
            recommended_action: "Quarantine; applications regenerate caches on demand".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "system.library-cache.group".into(),
            module: "system.cache".into(),
            target: CleanTarget::Caches,
            category: Category::Caches,
            root: Path::new("/Library/Caches").to_path_buf(),
            depth: 1,
            risk: RiskLevel::Review,
            min_age_days: age.max(14),
            confidence: 55,
            reason: "System-wide cache; removal may require administrator permissions".into(),
            recommended_action: "Review manually; Purge never escalates privileges".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        },
    ]
}
