use std::path::Path;

use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};

/// Temporary data is deliberately limited to a narrow, user-owned location.
///
/// Purge never recursively deletes `/private/var`, `/private/var/folders`, or
/// `$TMPDIR`: those trees contain live process state and security material.
#[must_use]
pub fn rules(home: &Path) -> Vec<GroupRule> {
    vec![GroupRule {
        id: "system.temporary-items".into(),
        module: "system.temporary".into(),
        target: CleanTarget::Temporary,
        category: Category::Temporary,
        root: home.join("Library/Caches/TemporaryItems"),
        depth: 1,
        risk: RiskLevel::Safe,
        min_age_days: 1,
        confidence: 78,
        reason: "Abandoned temporary item in the user's temporary-items cache".into(),
        recommended_action: "Quarantine; temporary data is not durable state".into(),
        process_checks: Vec::new(),
        manifest: None,
        leftover: false,
    }]
}
