use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::GroupRule;

use super::{caches, logs, temporary};

#[must_use]
pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    let mut rules = caches::rules(home, config);
    rules.extend(logs::rules(home, config.cleanup.minimum_age_days));
    rules.extend(temporary::rules(home));
    rules
}

/// A compact system junk inventory for status output.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SystemSummary {
    pub cache_roots: Vec<String>,
    pub log_roots: Vec<String>,
    pub temporary_roots: Vec<String>,
}

#[must_use]
pub fn summary(home: &Path) -> SystemSummary {
    SystemSummary {
        cache_roots: vec![
            home.join("Library/Caches").display().to_string(),
            "/Library/Caches".to_string(),
        ],
        log_roots: vec![
            home.join("Library/Logs").display().to_string(),
            "/Library/Logs".to_string(),
        ],
        temporary_roots: vec![
            home.join("Library/Caches/TemporaryItems")
                .display()
                .to_string(),
        ],
    }
}
