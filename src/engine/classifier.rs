use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::Config;
use crate::engine::scanner::{EntryKind, WalkEntry};
use crate::model::{Category, CleanTarget, FileIdentity, RiskLevel};
use crate::modules::applications::ApplicationIndex;
use crate::modules::leftovers;
use crate::platform::macos::darwin::owner_label;
use crate::platform::macos::processes::ProcessSnapshot;
use crate::safety::protected_paths::protection_reason;
use crate::util::path::{display, path_serde};

#[derive(Debug, Clone)]
pub struct GroupRule {
    pub id: String,
    pub module: String,
    pub target: CleanTarget,
    pub category: Category,
    pub root: PathBuf,
    pub depth: usize,
    pub risk: RiskLevel,
    pub min_age_days: u64,
    pub confidence: u8,
    pub reason: String,
    pub recommended_action: String,
    pub process_checks: Vec<&'static str>,
    pub manifest: Option<ManifestRequirement>,
    pub leftover: bool,
}

#[derive(Debug, Clone)]
pub struct ArtifactRule {
    pub id: String,
    pub module: String,
    pub target: CleanTarget,
    pub dir_name: OsString,
    pub risk: RiskLevel,
    pub min_age_days: u64,
    pub confidence: u8,
    pub reason: String,
    pub recommended_action: String,
    pub process_checks: Vec<&'static str>,
    pub manifest: Option<ManifestRequirement>,
}

#[derive(Debug, Clone)]
pub enum ManifestRequirement {
    ParentFile(&'static str),
    ParentAny(&'static [&'static str]),
    UnitFile(&'static str),
    UnitOrParentAny {
        unit_file: &'static str,
        parent_any: &'static [&'static str],
    },
}

impl ManifestRequirement {
    #[must_use]
    pub fn satisfied_by(&self, unit: &Path) -> bool {
        let parent = unit.parent();
        match self {
            Self::ParentFile(name) => parent.is_some_and(|parent| parent.join(name).is_file()),
            Self::ParentAny(names) => {
                parent.is_some_and(|parent| names.iter().any(|name| parent.join(name).is_file()))
            }
            Self::UnitFile(name) => unit.join(name).is_file(),
            Self::UnitOrParentAny {
                unit_file,
                parent_any,
            } => {
                unit.join(unit_file).is_file()
                    || parent.is_some_and(|parent| {
                        parent_any.iter().any(|name| parent.join(name).is_file())
                    })
            }
        }
    }

    #[must_use]
    pub fn description(&self) -> &'static str {
        match self {
            Self::ParentFile(name) | Self::UnitFile(name) => name,
            Self::ParentAny(names) => names.first().copied().unwrap_or("manifest"),
            Self::UnitOrParentAny { unit_file, .. } => unit_file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GroupKey {
    rule_id: String,
    unit: PathBuf,
}

#[derive(Debug, Clone)]
struct GroupAccumulator {
    id: String,
    module: String,
    target: CleanTarget,
    category: Category,
    risk: RiskLevel,
    min_age_days: u64,
    confidence: u8,
    reason: String,
    recommended_action: String,
    process_checks: Vec<&'static str>,
    manifest: Option<ManifestRequirement>,
    leftover: bool,
    requires_dir: bool,
    unit: PathBuf,
    unit_kind: Option<EntryKind>,
    unit_identity: Option<FileIdentity>,
    logical_size: u64,
    allocated_size: u64,
    item_count: u64,
    max_mtime_ns: i64,
    contains_symlink: bool,
    owners: HashSet<u32>,
}

impl GroupAccumulator {
    fn from_rule(rule: &GroupRule, unit: PathBuf) -> Self {
        Self {
            id: rule.id.clone(),
            module: rule.module.clone(),
            target: rule.target,
            category: rule.category,
            risk: rule.risk,
            min_age_days: rule.min_age_days,
            confidence: rule.confidence,
            reason: rule.reason.clone(),
            recommended_action: rule.recommended_action.clone(),
            process_checks: rule.process_checks.clone(),
            manifest: rule.manifest.clone(),
            leftover: rule.leftover,
            requires_dir: false,
            unit,
            unit_kind: None,
            unit_identity: None,
            logical_size: 0,
            allocated_size: 0,
            item_count: 0,
            max_mtime_ns: i64::MIN,
            contains_symlink: false,
            owners: HashSet::new(),
        }
    }

    fn from_artifact(rule: &ArtifactRule, unit: PathBuf) -> Self {
        Self {
            id: rule.id.clone(),
            module: rule.module.clone(),
            target: rule.target,
            category: Category::Developer,
            risk: rule.risk,
            min_age_days: rule.min_age_days,
            confidence: rule.confidence,
            reason: rule.reason.clone(),
            recommended_action: rule.recommended_action.clone(),
            process_checks: rule.process_checks.clone(),
            manifest: rule.manifest.clone(),
            leftover: false,
            requires_dir: true,
            unit,
            unit_kind: None,
            unit_identity: None,
            logical_size: 0,
            allocated_size: 0,
            item_count: 0,
            max_mtime_ns: i64::MIN,
            contains_symlink: false,
            owners: HashSet::new(),
        }
    }

    fn observe(&mut self, entry: &WalkEntry) {
        if entry.path == self.unit {
            self.unit_kind = Some(entry.kind);
            self.unit_identity = Some(entry.identity.clone());
        }
        self.item_count += 1;
        if entry.identity.mtime_ns > self.max_mtime_ns {
            self.max_mtime_ns = entry.identity.mtime_ns;
        }
        self.owners.insert(entry.identity.uid);
        if entry.kind == EntryKind::Symlink {
            self.contains_symlink = true;
            return;
        }
        if entry.duplicate_hardlink {
            return;
        }
        self.logical_size = self.logical_size.saturating_add(entry.identity.size);
        self.allocated_size = self
            .allocated_size
            .saturating_add(entry.identity.allocated_size);
    }
}

pub struct Classifier<'a> {
    home: PathBuf,
    config: &'a Config,
    rules: Vec<GroupRule>,
    artifacts: Vec<ArtifactRule>,
    developer_roots: Vec<PathBuf>,
    processes: ProcessSnapshot,
    applications: Option<&'a ApplicationIndex>,
    groups: HashMap<GroupKey, GroupAccumulator>,
    skipped: Vec<String>,
    current_uid: u32,
}

impl<'a> Classifier<'a> {
    #[must_use]
    pub fn new(
        home: PathBuf,
        config: &'a Config,
        rules: Vec<GroupRule>,
        artifacts: Vec<ArtifactRule>,
        developer_roots: Vec<PathBuf>,
        processes: ProcessSnapshot,
        applications: Option<&'a ApplicationIndex>,
    ) -> Self {
        let mut rules = rules;
        rules.sort_by(|left, right| {
            right
                .root
                .components()
                .count()
                .cmp(&left.root.components().count())
        });
        Self {
            home,
            config,
            rules,
            artifacts,
            developer_roots,
            processes,
            applications,
            groups: HashMap::new(),
            skipped: Vec::new(),
            current_uid: crate::platform::macos::darwin::euid(),
        }
    }

    pub fn observe(&mut self, entry: &WalkEntry) {
        if let Some((rule, unit)) = self.resolve_group_rule(&entry.path) {
            let key = GroupKey {
                rule_id: rule.id.clone(),
                unit: unit.clone(),
            };
            let accumulator = GroupAccumulator::from_rule(rule, unit);
            self.groups.entry(key).or_insert(accumulator).observe(entry);
            return;
        }
        if let Some((rule, unit)) = self.resolve_artifact(&entry.path) {
            let key = GroupKey {
                rule_id: rule.id.clone(),
                unit: unit.clone(),
            };
            let accumulator = GroupAccumulator::from_artifact(rule, unit);
            self.groups.entry(key).or_insert(accumulator).observe(entry);
        }
    }

    fn resolve_group_rule(&self, path: &Path) -> Option<(&GroupRule, PathBuf)> {
        for rule in &self.rules {
            if !path.starts_with(&rule.root) {
                continue;
            }
            let unit = if rule.depth == 0 {
                rule.root.clone()
            } else {
                let relative = path.strip_prefix(&rule.root).ok()?;
                let components: Vec<_> = relative
                    .components()
                    .filter_map(|component| match component {
                        std::path::Component::Normal(name) => Some(name),
                        _ => None,
                    })
                    .take(rule.depth)
                    .collect();
                if components.len() < rule.depth {
                    return None;
                }
                let mut unit = rule.root.clone();
                for component in components {
                    unit.push(component);
                }
                unit
            };
            return Some((rule, unit));
        }
        None
    }

    fn resolve_artifact(&self, path: &Path) -> Option<(&ArtifactRule, PathBuf)> {
        if self.artifacts.is_empty() {
            return None;
        }
        let developer_root = self
            .developer_roots
            .iter()
            .find(|root| path.starts_with(root))?;
        let relative = path.strip_prefix(developer_root).ok()?;
        let mut current = developer_root.clone();
        for component in relative.components() {
            let std::path::Component::Normal(name) = component else {
                continue;
            };
            current.push(name);
            if let Some(rule) = self.artifacts.iter().find(|rule| rule.dir_name == name) {
                return Some((rule, current));
            }
        }
        None
    }

    pub fn finalize(mut self) -> (Vec<Candidate>, Vec<String>) {
        let mut candidates = Vec::new();
        let mut skipped = std::mem::take(&mut self.skipped);
        let groups = std::mem::take(&mut self.groups);
        for (key, group) in groups {
            let unit = &key.unit;
            if protection_reason(unit, &self.home).is_some() {
                // These are expected protections, not scan failures.
                continue;
            }
            if self
                .config
                .excluded_paths(&self.home)
                .iter()
                .any(|excluded| {
                    unit == excluded || unit.starts_with(excluded) || excluded.starts_with(unit)
                })
            {
                continue;
            }
            let metadata = match std::fs::symlink_metadata(unit) {
                Ok(metadata) => metadata,
                Err(error) => {
                    skipped.push(format!("{}: disappeared ({error})", display(unit)));
                    continue;
                }
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if group.requires_dir && !metadata.is_dir() {
                continue;
            }
            let observed = group.unit_identity.as_ref();
            let current_identity = FileIdentity::from_metadata(&metadata);
            if observed.is_some_and(|observed| !observed.matches_metadata(&metadata)) {
                skipped.push(format!("{}: changed during scan", display(unit)));
                continue;
            }
            if !group
                .unit_kind
                .is_some_and(|kind| kind != EntryKind::Symlink)
            {
                skipped.push(format!("{}: unit was not observed safely", display(unit)));
                continue;
            }
            if let Some(requirement) = &group.manifest
                && !requirement.satisfied_by(unit)
            {
                continue;
            }
            if group.target == CleanTarget::Leftovers && group.leftover {
                let Some(index) = self.applications else {
                    skipped.push(format!(
                        "{}: application index unavailable; leftovers withheld",
                        display(unit)
                    ));
                    continue;
                };
                match leftovers::assess(unit, index, &self.processes) {
                    leftovers::LeftoverAssessment::NotLeftover { .. } => continue,
                    leftovers::LeftoverAssessment::Leftover {
                        confidence,
                        evidence,
                        reason,
                    } => {
                        if let Some(candidate) = self.build_candidate(
                            group,
                            &current_identity,
                            &metadata,
                            confidence,
                            RiskLevel::Review,
                            reason,
                            evidence,
                        ) {
                            candidates.push(candidate);
                        }
                    }
                }
                continue;
            }

            let mut risk = group.risk;
            let mut confidence = group.confidence;
            let mut evidence = vec![format!("rule: {}", group.id)];
            let age = age_days_from_ns(group.max_mtime_ns);
            if group.min_age_days > 0 {
                if age < group.min_age_days {
                    risk = risk.max(RiskLevel::Review);
                    confidence = confidence.saturating_sub(15);
                    evidence.push(format!(
                        "modified {age} day(s) ago; age threshold is {} day(s)",
                        group.min_age_days
                    ));
                } else {
                    evidence.push(format!(
                        "modified {age} day(s) ago; exceeds {} day threshold",
                        group.min_age_days
                    ));
                }
            } else {
                evidence.push(format!("modified {age} day(s) ago"));
            }
            if !group.process_checks.is_empty() {
                if let Some(process) = self.processes.matched(&group.process_checks) {
                    // Active browsers and Xcode are a corruption risk even in
                    // deep mode; package-manager activity is REVIEW because it
                    // is often short-lived and still rechecked via lsof.
                    if group.id.starts_with("browser.") || group.id.starts_with("xcode.") {
                        risk = RiskLevel::High;
                    } else {
                        risk = risk.max(RiskLevel::Review);
                    }
                    confidence = confidence.saturating_sub(20);
                    evidence.push(format!(
                        "related process is running: {} (pid {})",
                        process.name, process.pid
                    ));
                } else {
                    evidence.push(format!(
                        "no related process running ({})",
                        group.process_checks.join(", ")
                    ));
                }
            }
            if group.owners.len() > 1 || group.owners.iter().any(|uid| *uid != self.current_uid) {
                risk = risk.max(RiskLevel::Review);
                confidence = confidence.saturating_sub(10);
                evidence.push("mixed ownership; elevated permissions may be required".into());
            }
            if group.contains_symlink {
                evidence.push("contains symbolic links; they will not be followed".into());
            }
            if age >= 90 {
                confidence = confidence.saturating_add(3);
            }
            let reason = if evidence
                .iter()
                .any(|line| line.starts_with("related process is running"))
            {
                format!("{}. Related application is active.", group.reason)
            } else if group.min_age_days > 0 && age < group.min_age_days {
                format!("{}. Recently used; review before cleaning.", group.reason)
            } else {
                group.reason.clone()
            };
            if let Some(candidate) = self.build_candidate(
                group,
                &current_identity,
                &metadata,
                confidence.min(95),
                risk,
                reason,
                evidence,
            ) {
                candidates.push(candidate);
            }
        }

        candidates.sort_by(|left, right| {
            right
                .allocated_size
                .cmp(&left.allocated_size)
                .then_with(|| left.path.cmp(&right.path))
        });
        candidates.dedup_by(|left, right| left.path == right.path);
        let max = self.config.reporting.max_candidates.max(1);
        if candidates.len() > max {
            skipped.push(format!(
                "candidate list truncated from {} to {} entries",
                candidates.len(),
                max
            ));
            candidates.truncate(max);
        }
        (candidates, skipped)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_candidate(
        &self,
        group: GroupAccumulator,
        identity: &FileIdentity,
        metadata: &std::fs::Metadata,
        confidence: u8,
        risk: RiskLevel,
        reason: String,
        evidence: Vec<String>,
    ) -> Option<Candidate> {
        if !risk.is_cleanable() && risk == RiskLevel::Protected {
            return None;
        }
        let last_modified = timestamp_from_ns(group.max_mtime_ns)
            .or_else(|| metadata.modified().ok().map(system_time_rfc3339))
            .unwrap_or_else(|| "unknown".into());
        Some(Candidate {
            id: Uuid::new_v4().to_string(),
            path: group.unit,
            category: group.category,
            target: group.target,
            module: group.module,
            logical_size: group.logical_size,
            allocated_size: group.allocated_size,
            last_modified,
            owner: owner_label(identity.uid),
            risk_level: risk,
            confidence: confidence.max(5),
            reason,
            rule_id: group.id,
            recommended_action: group.recommended_action,
            is_dir: identity.is_dir,
            item_count: group.item_count,
            evidence,
            identity: identity.clone(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    #[serde(with = "path_serde")]
    pub path: PathBuf,
    pub category: Category,
    pub target: CleanTarget,
    pub module: String,
    pub logical_size: u64,
    pub allocated_size: u64,
    pub last_modified: String,
    pub owner: String,
    pub risk_level: RiskLevel,
    pub confidence: u8,
    pub reason: String,
    pub rule_id: String,
    pub recommended_action: String,
    pub is_dir: bool,
    pub item_count: u64,
    pub evidence: Vec<String>,
    pub identity: FileIdentity,
}

impl Candidate {
    #[must_use]
    pub fn display_path(&self) -> String {
        display(&self.path)
    }

    #[must_use]
    pub fn quarantine_request(&self) -> crate::safety::QuarantineRequest {
        crate::safety::QuarantineRequest {
            path: self.path.clone(),
            identity: self.identity.clone(),
            logical_size: self.logical_size,
            allocated_size: self.allocated_size,
            category: self.category.label().to_string(),
            module: self.module.clone(),
            risk: self.risk_level,
            rule_id: self.rule_id.clone(),
            reason: self.reason.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RiskSummary {
    pub safe_items: u64,
    pub safe_allocated_bytes: u64,
    pub review_items: u64,
    pub review_allocated_bytes: u64,
    pub high_items: u64,
    pub high_allocated_bytes: u64,
}

impl RiskSummary {
    #[must_use]
    pub fn from_candidates(candidates: &[Candidate]) -> Self {
        let mut summary = Self::default();
        for candidate in candidates {
            match candidate.risk_level {
                RiskLevel::Safe => {
                    summary.safe_items += 1;
                    summary.safe_allocated_bytes = summary
                        .safe_allocated_bytes
                        .saturating_add(candidate.allocated_size);
                }
                RiskLevel::Review => {
                    summary.review_items += 1;
                    summary.review_allocated_bytes = summary
                        .review_allocated_bytes
                        .saturating_add(candidate.allocated_size);
                }
                RiskLevel::High => {
                    summary.high_items += 1;
                    summary.high_allocated_bytes = summary
                        .high_allocated_bytes
                        .saturating_add(candidate.allocated_size);
                }
                RiskLevel::Protected => {}
            }
        }
        summary
    }
}

fn age_days_from_ns(ns: i64) -> u64 {
    if ns == i64::MIN {
        return 0;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos() as i64;
    let nanos = (now - ns).max(0);
    (nanos / (86_400_i64 * 1_000_000_000)) as u64
}

fn timestamp_from_ns(ns: i64) -> Option<String> {
    if ns == i64::MIN {
        return None;
    }
    let seconds = ns.div_euclid(1_000_000_000);
    let nanos = ns.rem_euclid(1_000_000_000) as u32;
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|datetime| datetime.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn system_time_rfc3339(time: SystemTime) -> String {
    let datetime: DateTime<Utc> = time.into();
    datetime.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[must_use]
pub fn filter_rules(rules: Vec<GroupRule>, targets: &[CleanTarget]) -> Vec<GroupRule> {
    rules
        .into_iter()
        .filter(|rule| targets.iter().any(|target| target.matches(rule.target)))
        .collect()
}

#[must_use]
pub fn filter_artifacts(rules: Vec<ArtifactRule>, targets: &[CleanTarget]) -> Vec<ArtifactRule> {
    rules
        .into_iter()
        .filter(|rule| targets.iter().any(|target| target.matches(rule.target)))
        .collect()
}

#[must_use]
pub fn protected_descent(path: &Path, home: &Path) -> bool {
    protection_reason(path, home).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::engine::scanner::{self, WalkOptions};
    use crate::util::cancel::CancelToken;

    #[test]
    fn groups_cache_children_and_ignores_root() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let cache_root = home.join("Library/Caches");
        std::fs::create_dir_all(cache_root.join("com.example.old")).unwrap();
        std::fs::write(cache_root.join("com.example.old/blob"), vec![0_u8; 1024]).unwrap();
        let config = Config::default();
        let rules = vec![GroupRule {
            id: "user.cache.group".into(),
            module: "system.cache".into(),
            target: CleanTarget::Caches,
            category: Category::Caches,
            root: cache_root.clone(),
            depth: 1,
            risk: RiskLevel::Safe,
            min_age_days: 1,
            confidence: 80,
            reason: "Test cache".into(),
            recommended_action: "Quarantine".into(),
            process_checks: vec![],
            manifest: None,
            leftover: false,
        }];
        let mut classifier = Classifier::new(
            home.to_path_buf(),
            &config,
            rules,
            vec![],
            vec![],
            ProcessSnapshot::capture(),
            None,
        );
        let mut events = Vec::new();
        let stats = scanner::walk(
            &[cache_root],
            &WalkOptions::default(),
            &CancelToken::new_local(),
            |event| events.push(event),
        );
        assert!(stats.files_seen >= 1);
        for event in events {
            if let scanner::WalkEvent::Entry(entry) = event {
                classifier.observe(&entry);
            }
        }
        let (candidates, _) = classifier.finalize();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].path,
            home.join("Library/Caches/com.example.old")
        );
    }
}
