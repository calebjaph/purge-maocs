use std::path::Path;

use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};

/// Logs are recreated by their owners. The safe age threshold is applied by
/// the classifier, and open files are checked again immediately before an
/// operation.
#[must_use]
pub fn rules(home: &Path, minimum_age_days: u64) -> Vec<GroupRule> {
    vec![
        GroupRule {
            id: "system.user-log".into(),
            module: "system.logs".into(),
            target: CleanTarget::Logs,
            category: Category::Logs,
            root: home.join("Library/Logs"),
            depth: 1,
            risk: RiskLevel::Safe,
            min_age_days: minimum_age_days,
            confidence: 80,
            reason: "Old user log files".into(),
            recommended_action: "Quarantine; logs regenerate".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "system.diagnostic-reports".into(),
            module: "system.logs".into(),
            target: CleanTarget::Logs,
            category: Category::Logs,
            root: home.join("Library/Logs/DiagnosticReports"),
            depth: 1,
            risk: RiskLevel::Safe,
            min_age_days: minimum_age_days,
            confidence: 82,
            reason: "Old diagnostic reports".into(),
            recommended_action: "Quarantine old crash reports".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        },
        GroupRule {
            id: "system.system-log".into(),
            module: "system.logs".into(),
            target: CleanTarget::Logs,
            category: Category::Logs,
            root: Path::new("/Library/Logs").to_path_buf(),
            depth: 1,
            risk: RiskLevel::Review,
            min_age_days: minimum_age_days.max(14),
            confidence: 55,
            reason: "System logs; administrator permissions may be required".into(),
            recommended_action: "Review manually; Purge does not elevate privileges".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: false,
        },
    ]
}
