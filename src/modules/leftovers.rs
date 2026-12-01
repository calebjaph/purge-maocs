use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::engine::classifier::GroupRule;
use crate::model::{Category, CleanTarget, RiskLevel};
use crate::modules::applications::ApplicationIndex;
use crate::platform::macos::processes::ProcessSnapshot;
use crate::util::time::{age_days, metadata_modified_rfc3339};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LeftoverAssessment {
    NotLeftover {
        reason: String,
    },
    Leftover {
        confidence: u8,
        evidence: Vec<String>,
        reason: String,
    },
}

const GENERIC_NAMES: &[&str] = &[
    "byhost",
    "cloudkit",
    "common",
    "crashreporter",
    "fileprovider",
    "icloud",
    "knowledge",
    "loginwindow",
    "mobile",
    "purge",
    "sharedfilelist",
    "system",
    "usernoted",
];

/// Application-support locations are analyzed, never assumed to be junk.
/// Every unit is REVIEW at most and requires evidence from the application
/// index and process table.
#[must_use]
pub fn rules(home: &Path) -> Vec<GroupRule> {
    let library = home.join("Library");
    let roots = [
        (
            "leftovers.application-support",
            library.join("Application Support"),
        ),
        ("leftovers.preferences", library.join("Preferences")),
        ("leftovers.containers", library.join("Containers")),
        (
            "leftovers.group-containers",
            library.join("Group Containers"),
        ),
        (
            "leftovers.saved-state",
            library.join("Saved Application State"),
        ),
        ("leftovers.httpstorages", library.join("HTTPStorages")),
        ("leftovers.launch-agents", library.join("LaunchAgents")),
    ];
    roots
        .into_iter()
        .map(|(id, root)| GroupRule {
            id: id.into(),
            module: "applications.leftovers".into(),
            target: CleanTarget::Leftovers,
            category: Category::ApplicationLeftovers,
            root,
            depth: 1,
            risk: RiskLevel::Review,
            min_age_days: 0,
            confidence: 30,
            reason: "Possible leftover from an application that is no longer installed".into(),
            recommended_action:
                "Inspect the evidence and quarantine only after confirming the app is gone".into(),
            process_checks: Vec::new(),
            manifest: None,
            leftover: true,
        })
        .collect()
}

pub fn assess(
    unit: &Path,
    index: &ApplicationIndex,
    processes: &ProcessSnapshot,
) -> LeftoverAssessment {
    if !index.complete {
        return LeftoverAssessment::NotLeftover {
            reason: "application index is incomplete; no leftovers are proposed".into(),
        };
    }
    let Some(identifier) = identifier_from_path(unit) else {
        return LeftoverAssessment::NotLeftover {
            reason: "cannot derive an application identifier".into(),
        };
    };
    let key = normalize_identifier(&identifier);
    if key.len() < 3 || GENERIC_NAMES.contains(&key.as_str()) {
        return LeftoverAssessment::NotLeftover {
            reason: format!("generic or unverifiable identifier: {identifier}"),
        };
    }
    if ApplicationIndex::is_apple_identifier(&key) {
        return LeftoverAssessment::NotLeftover {
            reason: "Apple-owned identifier".into(),
        };
    }
    if let Some(app) = index.lookup(&key) {
        return LeftoverAssessment::NotLeftover {
            reason: format!("installed application matched: {}", app.path.display()),
        };
    }
    if let Some(process) = processes.matched(&[&key, &identifier]) {
        return LeftoverAssessment::NotLeftover {
            reason: format!(
                "related process is running: {} (pid {})",
                process.name, process.pid
            ),
        };
    }

    let metadata = match std::fs::symlink_metadata(unit) {
        Ok(metadata) => metadata,
        Err(error) => {
            return LeftoverAssessment::NotLeftover {
                reason: format!("cannot inspect candidate: {error}"),
            };
        }
    };
    let age = metadata.modified().map_or(0, age_days);
    let root_kind = unit
        .parent()
        .and_then(Path::file_name)
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let mut confidence: u8 = match root_kind.as_str() {
        "Containers" | "Group Containers" => 50,
        "Preferences" | "LaunchAgents" | "HTTPStorages" | "Saved Application State" => 45,
        "Application Support" => 32,
        _ => 28,
    };
    if key.contains('.') {
        confidence = confidence.saturating_add(10);
    }
    if age >= 180 {
        confidence = confidence.saturating_add(10);
    } else if age >= 30 {
        confidence = confidence.saturating_add(5);
    }
    let mut evidence = vec![
        format!("identifier: {identifier}"),
        format!("data class: {root_kind}"),
        "no installed application bundle matched this identifier".into(),
        "no running process matched this identifier".into(),
        format!(
            "last modified {} ({age} days ago)",
            metadata_modified_rfc3339(&metadata)
        ),
        format!("application index sources: {}", index.sources.join(", ")),
        "Application Support, Containers, Preferences and Group Containers are never auto-classified as safe".into(),
    ];

    if unit
        .extension()
        .is_some_and(|extension| extension == "plist")
        && root_kind == "LaunchAgents"
        && let Some(note) = inspect_launch_agent(unit, index)
    {
        confidence = confidence.saturating_add(10);
        evidence.push(note);
    }

    LeftoverAssessment::Leftover {
        confidence: confidence.min(85),
        evidence,
        reason: format!(
            "Possible leftover for '{identifier}'; no matching installed app or active process was found."
        ),
    }
}

fn identifier_from_path(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let mut identifier = name.to_string();
    for suffix in [".savedState", ".binarycookies", ".plist"] {
        if let Some(stripped) = identifier.strip_suffix(suffix) {
            identifier = stripped.to_string();
        }
    }
    (!identifier.is_empty()).then_some(identifier)
}

fn normalize_identifier(identifier: &str) -> String {
    let mut value = identifier.trim().to_ascii_lowercase();
    loop {
        if let Some(stripped) = value.strip_prefix("group.") {
            value = stripped.to_string();
            continue;
        }
        if let Some(stripped) = value.strip_prefix("systemgroup.") {
            value = stripped.to_string();
            continue;
        }
        if value.len() > 11 && value.as_bytes()[10] == b'.' {
            value = value[11..].to_string();
            continue;
        }
        break;
    }
    value
}

fn inspect_launch_agent(path: &Path, index: &ApplicationIndex) -> Option<String> {
    let value = plist::Value::from_file(path).ok()?;
    let dict = value.as_dictionary()?;
    let label = dict
        .get("Label")
        .and_then(plist::Value::as_string)
        .unwrap_or_default();
    if !label.is_empty() && index.lookup(&normalize_identifier(label)).is_some() {
        return Some(format!("LaunchAgent label matches installed app: {label}"));
    }
    let program = dict
        .get("Program")
        .and_then(plist::Value::as_string)
        .map(ToString::to_string)
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(plist::Value::as_array)
                .and_then(|arguments| arguments.first())
                .and_then(plist::Value::as_string)
                .map(ToString::to_string)
        })?;
    if !Path::new(&program).exists() {
        Some(format!(
            "LaunchAgent references an executable that no longer exists: {program}"
        ))
    } else {
        Some(format!("LaunchAgent executable exists: {program}"))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn apple_and_installed_are_not_leftovers() {
        let dir = tempdir().unwrap();
        let support = dir.path().join("Application Support");
        std::fs::create_dir_all(support.join("com.apple.Something")).unwrap();
        let index = ApplicationIndex::from_roots(&[]);
        let snapshot = ProcessSnapshot::capture();
        assert!(matches!(
            assess(&support.join("com.apple.Something"), &index, &snapshot),
            LeftoverAssessment::NotLeftover { .. }
        ));
    }

    #[test]
    fn unknown_app_support_is_review_evidence() {
        let dir = tempdir().unwrap();
        let home_app = dir.path().join("Applications/Installed.app/Contents");
        std::fs::create_dir_all(&home_app).unwrap();
        std::fs::write(
            home_app.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.installed.app</string><key>CFBundleName</key><string>Installed</string></dict></plist>"#,
        )
        .unwrap();
        let index = ApplicationIndex::from_roots(&[dir.path().join("Applications")]);
        let support = dir.path().join("Application Support");
        let candidate = support.join("com.removed.thing");
        std::fs::create_dir_all(&candidate).unwrap();
        std::fs::write(candidate.join("data"), b"data").unwrap();
        let snapshot = ProcessSnapshot::capture();
        match assess(&candidate, &index, &snapshot) {
            LeftoverAssessment::Leftover {
                confidence,
                evidence,
                ..
            } => {
                assert!(confidence >= 30);
                assert!(evidence.iter().any(|line| line.contains("no installed")));
            }
            LeftoverAssessment::NotLeftover { reason } => panic!("unexpected: {reason}"),
        }
    }
}
