use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::util::exec::run_capture;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub bundle_id: Option<String>,
    pub name: String,
    pub display_name: Option<String>,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationIndex {
    pub apps: Vec<InstalledApp>,
    pub complete: bool,
    pub sources: Vec<String>,
    pub warnings: Vec<String>,
}

impl ApplicationIndex {
    pub fn build(home: &Path) -> Result<Self> {
        let mut roots = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
            home.join("Applications"),
        ];
        for path in crate::util::exec::which("mdfind").iter() {
            let output = run_capture(
                &path.to_string_lossy(),
                &["kMDItemContentType == com.apple.application-bundle"],
                Duration::from_secs(4),
                true,
            );
            if let Ok(output) = output {
                if output.success {
                    for line in output.stdout.lines().map(str::trim) {
                        if line.ends_with(".app") {
                            roots.push(PathBuf::from(line));
                        }
                    }
                }
            }
            break;
        }
        Ok(Self::from_roots(&roots))
    }

    #[must_use]
    pub fn from_roots(roots: &[PathBuf]) -> Self {
        let mut apps = Vec::new();
        let mut sources = Vec::new();
        let mut warnings = Vec::new();
        let mut seen = HashSet::new();
        for root in roots {
            if !root.exists() {
                continue;
            }
            sources.push(root.display().to_string());
            if root.extension().is_some_and(|extension| extension == "app") {
                if seen.insert(root.clone()) {
                    if let Some(app) = read_app(root) {
                        apps.push(app);
                    }
                }
                continue;
            }
            let mut pending = vec![(root.clone(), 0_usize)];
            while let Some((directory, depth)) = pending.pop() {
                if depth > 5 {
                    continue;
                }
                let entries = match std::fs::read_dir(&directory) {
                    Ok(entries) => entries,
                    Err(error) => {
                        if depth == 0 {
                            warnings.push(format!("{}: {error}", directory.display()));
                        }
                        continue;
                    }
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    if file_type.is_symlink() {
                        continue;
                    }
                    if file_type.is_dir() {
                        if path.extension().is_some_and(|extension| extension == "app") {
                            if seen.insert(path.clone()) {
                                if let Some(app) = read_app(&path) {
                                    apps.push(app);
                                }
                            }
                        } else {
                            pending.push((path, depth + 1));
                        }
                    }
                }
            }
        }
        apps.sort_by(|left, right| left.name.cmp(&right.name));
        let complete = !apps.is_empty();
        if apps.is_empty() {
            warnings.push("no installed application bundles could be indexed".into());
        }
        Self {
            apps,
            complete,
            sources,
            warnings,
        }
    }

    #[must_use]
    pub fn lookup(&self, identifier: &str) -> Option<&InstalledApp> {
        let variants = identifier_variants(identifier);
        for app in &self.apps {
            if let Some(bundle_id) = &app.bundle_id {
                let bundle_id = bundle_id.to_ascii_lowercase();
                if variants.iter().any(|variant| *variant == bundle_id) {
                    return Some(app);
                }
            }
        }
        let normalized_app_names: Vec<(String, &InstalledApp)> = self
            .apps
            .iter()
            .flat_map(|app| {
                let mut names = vec![app.name.clone()];
                if let Some(display) = &app.display_name {
                    names.push(display.clone());
                }
                if let Some(stem) = app.path.file_stem() {
                    names.push(stem.to_string_lossy().into_owned());
                }
                names
                    .into_iter()
                    .map(|name| normalize(&name))
                    .filter(|name| !name.is_empty())
                    .map(move |name| (name, app))
            })
            .collect();
        for variant in &variants {
            let normalized = normalize(variant);
            if normalized.len() < 3 {
                continue;
            }
            for (app_name, app) in &normalized_app_names {
                if *app_name == normalized {
                    return Some(app);
                }
                if normalized.len() >= 5
                    && app_name.len() >= 5
                    && (app_name.contains(&normalized) || normalized.contains(app_name))
                {
                    return Some(app);
                }
            }
        }
        None
    }

    #[must_use]
    pub fn is_apple_identifier(identifier: &str) -> bool {
        let lower = identifier.to_ascii_lowercase();
        lower.starts_with("com.apple.")
            || lower.starts_with("group.com.apple.")
            || lower == "com.apple"
            || lower.starts_with("apple.")
    }
}

fn read_app(path: &Path) -> Option<InstalledApp> {
    let info = path.join("Contents").join("Info.plist");
    let fallback_name = path
        .file_stem()
        .map_or_else(|| "Unknown".to_string(), |name| name.to_string_lossy().into_owned());
    let value = plist::Value::from_file(&info).ok();
    let dict = value.as_ref().and_then(plist::Value::as_dictionary);
    let bundle_id = dict
        .and_then(|dict| dict.get("CFBundleIdentifier"))
        .and_then(plist::Value::as_string)
        .map(ToString::to_string);
    let display_name = dict
        .and_then(|dict| dict.get("CFBundleDisplayName"))
        .and_then(plist::Value::as_string)
        .map(ToString::to_string);
    let name = dict
        .and_then(|dict| dict.get("CFBundleName"))
        .and_then(plist::Value::as_string)
        .map(ToString::to_string)
        .unwrap_or(fallback_name);
    Some(InstalledApp {
        bundle_id,
        name,
        display_name,
        path: path.to_path_buf(),
    })
}

fn identifier_variants(identifier: &str) -> Vec<String> {
    let mut variants = HashSet::new();
    let mut base = identifier.trim().to_ascii_lowercase();
    for suffix in [".savedstate", ".plist", ".binarycookies"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.to_string();
        }
    }
    let mut pending = vec![base];
    while let Some(value) = pending.pop() {
        if !variants.insert(value.clone()) {
            continue;
        }
        let mut stripped = value.as_str();
        for prefix in ["group.", "systemgroup."] {
            if let Some(rest) = stripped.strip_prefix(prefix) {
                pending.push(rest.to_string());
                stripped = rest;
            }
        }
        if value.len() > 11 && value.as_bytes()[10] == b'.' {
            // Group Containers often start with a 10-character Apple team id.
            pending.push(value[11..].to_string());
        }
        if let Some(rest) = value.strip_prefix("com.") {
            pending.push(rest.to_string());
        }
        let _ = stripped;
    }
    variants.into_iter().collect()
}

fn normalize(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn make_app(root: &Path, name: &str, bundle: &str) {
        let bundle_dir = root.join(format!("{name}.app/Contents"));
        std::fs::create_dir_all(&bundle_dir).unwrap();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bundle}</string>
<key>CFBundleName</key><string>{name}</string>
</dict></plist>"#
        );
        std::fs::write(bundle_dir.join("Info.plist"), plist).unwrap();
    }

    #[test]
    fn indexes_and_matches_apps() {
        let dir = tempdir().unwrap();
        make_app(dir.path(), "Example", "com.example.desktop");
        make_app(dir.path(), "Other", "org.example.other");
        let index = ApplicationIndex::from_roots(&[dir.path().to_path_buf()]);
        assert!(index.complete);
        assert_eq!(index.lookup("com.example.desktop").unwrap().name, "Example");
        assert_eq!(index.lookup("Example").unwrap().name, "Example");
        assert!(index.lookup("com.missing.app").is_none());
    }

    #[test]
    fn strips_team_prefix_and_group_prefix() {
        let variants = identifier_variants("ABCDEFGHIJ.group.com.example.app");
        assert!(variants.contains(&"com.example.app".to_string()));
    }
}
